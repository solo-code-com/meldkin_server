//! MCP Streamable HTTP endpoint (`POST /mcp`).

use std::time::Duration;

use axum::extract::State;
use axum::http::header::{AUTHORIZATION, RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use meldkin_protocol::envelope::WsMessage;
use meldkin_protocol::jsonrpc::{
    JsonRpcError, JsonRpcId, JsonRpcResponse, ERR_INTERNAL_ERROR, ERR_INVALID_REQUEST,
};
use serde_json::Value;
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::hub::state::PendingCall;
use crate::hub::HubAppState;
use crate::oauth::token::verify_access_token;
use crate::store::sqlite::UsageOutcome;

const MCP_REQUEST_TIMEOUT_MS: u64 = 20_000;

/// `POST /mcp`: verifies Bearer JWT, fails fast if device is offline (`-32001`),
/// forwards `WsMessage::McpRequest` over WebSocket, and returns JSON-RPC or `202 Accepted`.
pub async fn mcp_http_handler(
    State(state): State<HubAppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(token) = extract_bearer_token(&headers) else {
        return unauthorized_response(&state.config.public_base_url);
    };

    let Ok(claims) = verify_access_token(
        &state.config.jwt_secret,
        &state.config.public_base_url,
        &token,
    ) else {
        return unauthorized_response(&state.config.public_base_url);
    };

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(val) => val,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(JsonRpcResponse::err(
                    JsonRpcId::Null,
                    JsonRpcError::new(ERR_INVALID_REQUEST, "invalid JSON-RPC body"),
                )),
            )
                .into_response();
        }
    };

    let rpc_id = extract_jsonrpc_id(&payload);
    if payload.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return (
            StatusCode::BAD_REQUEST,
            Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::new(ERR_INVALID_REQUEST, "jsonrpc must be '2.0'"),
            )),
        )
            .into_response();
    }
    let is_unlimited = state.store.is_user_unlimited(&claims.sub).unwrap_or(false);
    if !is_unlimited {
        if let Err(retry_after) = state
            .rate_limiter
            .check_and_record(&claims.sub, state.config.rate_limit_per_min)
        {
            let _ = state
                .store
                .record_mcp_usage(&claims.sub, UsageOutcome::RateLimited);
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::new(ERR_INTERNAL_ERROR, "rate limit exceeded"),
                )),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            return resp;
        }
    }

    let is_notification = payload.get("id").is_none();

    let Some(conn) = state.hub.get_connection(&claims.sub, &claims.dev) else {
        let _ = state
            .store
            .record_mcp_usage(&claims.sub, UsageOutcome::Offline);
        return Json(JsonRpcResponse::err(
            rpc_id,
            JsonRpcError::device_offline("target desktop device is offline"),
        ))
        .into_response();
    };

    let relay_req_id = Uuid::new_v4();
    let (reply_tx, reply_rx) = oneshot::channel();
    if let Err(msg) = state.hub.try_insert_pending(
        relay_req_id,
        PendingCall {
            user_id: claims.sub.clone(),
            device_id: claims.dev.clone(),
            conn_id: conn.conn_id,
            reply_tx,
        },
    ) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::new(ERR_INTERNAL_ERROR, msg),
            )),
        )
            .into_response();
    }

    let allowed_roots = if claims.roots.is_empty() {
        None
    } else {
        Some(claims.roots)
    };

    let ws_req = WsMessage::McpRequest {
        relay_req_id,
        timeout_ms: MCP_REQUEST_TIMEOUT_MS,
        scope: claims.scope,
        allowed_roots,
        payload,
    };

    match conn.ws_tx.try_send(ws_req) {
        Ok(()) => {
            conn.touch_activity();
        }
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            state.hub.remove_pending(relay_req_id);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::new(ERR_INTERNAL_ERROR, "device WebSocket queue is full"),
                )),
            )
                .into_response();
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            state.hub.remove_pending(relay_req_id);
            return Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::device_offline("failed to deliver request to device"),
            ))
            .into_response();
        }
    }

    let waited =
        tokio::time::timeout(Duration::from_millis(MCP_REQUEST_TIMEOUT_MS), reply_rx).await;
    match waited {
        Ok(Ok(Ok(Value::Null))) => {
            let _ = state.store.record_mcp_usage(&claims.sub, UsageOutcome::Ok);
            StatusCode::ACCEPTED.into_response()
        }
        Ok(Ok(Ok(resp_payload))) => {
            let _ = state.store.record_mcp_usage(&claims.sub, UsageOutcome::Ok);
            if is_notification {
                StatusCode::ACCEPTED.into_response()
            } else {
                Json(resp_payload).into_response()
            }
        }
        Ok(Ok(Err((code, message)))) => {
            let _ = state
                .store
                .record_mcp_usage(&claims.sub, UsageOutcome::Error);
            Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::new(code, message),
            ))
            .into_response()
        }
        Ok(Err(_)) => {
            let _ = state
                .store
                .record_mcp_usage(&claims.sub, UsageOutcome::Error);
            Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::new(ERR_INTERNAL_ERROR, "relay response channel closed"),
            ))
            .into_response()
        }
        Err(_) => {
            let _ = state
                .store
                .record_mcp_usage(&claims.sub, UsageOutcome::Error);
            state.hub.remove_pending(relay_req_id);
            Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::gateway_timeout("desktop client timed out"),
            ))
            .into_response()
        }
    }
}

fn unauthorized_response(public_base_url: &str) -> Response {
    let base = public_base_url.trim_end_matches('/');
    let header_val =
        format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\"");
    let mut resp = StatusCode::UNAUTHORIZED.into_response();
    if let Ok(val) = HeaderValue::from_str(&header_val) {
        resp.headers_mut().insert(WWW_AUTHENTICATE, val);
    }
    resp
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let token = auth.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_owned())
    }
}

fn extract_jsonrpc_id(payload: &Value) -> JsonRpcId {
    match payload.get("id") {
        Some(Value::String(s)) => JsonRpcId::String(s.clone()),
        Some(Value::Number(n)) => n.as_i64().map(JsonRpcId::Number).unwrap_or(JsonRpcId::Null),
        _ => JsonRpcId::Null,
    }
}
