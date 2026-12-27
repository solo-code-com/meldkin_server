//! MCP Streamable HTTP endpoint (`POST /mcp`).

use std::time::Duration;

use axum::extract::State;
use axum::http::header::{AUTHORIZATION, RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use meldkin_protocol::envelope::WsMessage;
use meldkin_protocol::jsonrpc::{
    JsonRpcError, JsonRpcId, JsonRpcResponse, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
};
use serde_json::{json, Value};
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

    let auth_devices_vec: Vec<String> = claims
        .authorized_devices()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let active_devices = match state
        .store
        .filter_active_user_devices(&claims.sub, &auth_devices_vec)
    {
        Ok(devs) => devs,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::new(ERR_INTERNAL_ERROR, "failed to verify authorized devices"),
                )),
            )
                .into_response();
        }
    };

    if claims.devs.is_empty() {
        if !active_devices.iter().any(|d| d == &claims.dev) {
            let _ = state
                .store
                .record_mcp_usage(&claims.sub, UsageOutcome::Offline);
            return Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::device_offline("authorized device has been revoked"),
            ))
            .into_response();
        }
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
        return forward_to_device(
            state,
            conn,
            claims.sub,
            claims.dev,
            claims.scope,
            if claims.roots.is_empty() {
                None
            } else {
                Some(claims.roots)
            },
            payload,
            rpc_id,
            is_notification,
        )
        .await;
    }

    // Multi-device routing (`!claims.devs.is_empty()`).
    let method = payload.get("method").and_then(Value::as_str).unwrap_or("");
    let tool_name = if method == "tools/call" {
        payload
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
    } else {
        None
    };

    if tool_name == Some("list_roots") {
        let user_devices = state
            .store
            .list_user_devices(&claims.sub)
            .unwrap_or_default();
        let dev_names: std::collections::HashMap<String, String> =
            user_devices.into_iter().map(|d| (d.id, d.name)).collect();

        let mut roots_out = Vec::new();
        let mut devices_out = Vec::new();

        for dev_id in &active_devices {
            let dev_name = dev_names
                .get(dev_id)
                .cloned()
                .unwrap_or_else(|| dev_id.clone());
            if let Some(conn) = state.hub.get_connection(&claims.sub, dev_id) {
                match conn.roots_snapshot() {
                    Some(roots) => {
                        let mut count = 0usize;
                        for r in roots {
                            let qualified = format!("{dev_id}::{}", r.id);
                            if !claims.roots.is_empty()
                                && !claims
                                    .roots
                                    .iter()
                                    .any(|ar| ar == &r.id || ar == &qualified)
                            {
                                continue;
                            }
                            count += 1;
                            roots_out.push(json!({
                                "id": r.id,
                                "qualified_root": qualified,
                                "label": r.label,
                                "device_id": dev_id,
                                "device_name": conn.device_name,
                                "online": true
                            }));
                        }
                        devices_out.push(json!({
                            "device_id": dev_id,
                            "device_name": conn.device_name,
                            "online": true,
                            "root_metadata": if count == 0 { "empty" } else { "available" },
                            "roots_count": count
                        }));
                    }
                    None => {
                        devices_out.push(json!({
                            "device_id": dev_id,
                            "device_name": conn.device_name,
                            "online": true,
                            "root_metadata": "unsupported_legacy"
                        }));
                    }
                }
            } else {
                devices_out.push(json!({
                    "device_id": dev_id,
                    "device_name": dev_name,
                    "online": false,
                    "root_metadata": "offline"
                }));
            }
        }

        let _ = state.store.record_mcp_usage(&claims.sub, UsageOutcome::Ok);
        let text = serde_json::to_string_pretty(&json!({
            "multi_device": true,
            "default_device_id": claims.dev,
            "roots": roots_out,
            "devices": devices_out,
        }))
        .unwrap_or_else(|_| "{}".to_owned());

        return Json(JsonRpcResponse::ok(
            rpc_id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            }),
        ))
        .into_response();
    }

    let raw_root_arg = if method == "tools/call" {
        payload
            .get("params")
            .and_then(|p| p.get("arguments"))
            .and_then(|a| a.get("root"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    } else {
        None
    };

    let (target_device_id, mut forwarded_payload) = if let Some(raw_root) = raw_root_arg {
        if let Some((explicit_dev, bare_root)) = raw_root.split_once("::") {
            let explicit_dev = explicit_dev.trim();
            let bare_root = bare_root.trim();
            if bare_root.is_empty() {
                return Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        "qualified root must be '<device_id>::<root_id>'",
                    ),
                ))
                .into_response();
            }
            if !auth_devices_vec.iter().any(|d| d == explicit_dev) {
                return Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("device '{explicit_dev}' is not authorized for this token"),
                    ),
                ))
                .into_response();
            }
            if !active_devices.iter().any(|d| d == explicit_dev) {
                let _ = state
                    .store
                    .record_mcp_usage(&claims.sub, UsageOutcome::Offline);
                return Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::device_offline(format!(
                        "authorized device '{explicit_dev}' has been revoked"
                    )),
                ))
                .into_response();
            }
            if !claims.roots.is_empty()
                && !claims
                    .roots
                    .iter()
                    .any(|ar| ar == bare_root || ar == &raw_root)
            {
                return Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        format!("root '{raw_root}' is not in token allowed_roots"),
                    ),
                ))
                .into_response();
            }
            let mut next_payload = payload.clone();
            if let Some(args) = next_payload
                .get_mut("params")
                .and_then(|p| p.get_mut("arguments"))
                .and_then(Value::as_object_mut)
            {
                args.insert("root".to_owned(), Value::String(bare_root.to_owned()));
            }
            (explicit_dev.to_owned(), next_payload)
        } else {
            let mut matched = Vec::new();
            for dev_id in &active_devices {
                let qualified = format!("{dev_id}::{raw_root}");
                let root_allowed = claims.roots.is_empty()
                    || claims
                        .roots
                        .iter()
                        .any(|ar| ar == &raw_root || ar == &qualified);
                if !root_allowed {
                    continue;
                }
                if let Some(conn) = state.hub.get_connection(&claims.sub, dev_id) {
                    if let Some(roots) = conn.roots_snapshot() {
                        if roots.iter().any(|r| r.id == raw_root) {
                            matched.push(dev_id.clone());
                        }
                    }
                }
            }
            if matched.len() > 1 {
                return Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        format!(
                            "ambiguous root '{raw_root}' exists on multiple authorized devices; specify '<device_id>::{raw_root}'"
                        ),
                    ),
                ))
                .into_response();
            }
            if matched.len() == 1 {
                (matched.remove(0), payload.clone())
            } else {
                return Json(JsonRpcResponse::err(
                    rpc_id,
                    JsonRpcError::new(
                        ERR_INVALID_PARAMS,
                        format!(
                            "root '{raw_root}' not found on online authorized devices; call list_roots or specify '<device_id>::{raw_root}'"
                        ),
                    ),
                ))
                .into_response();
            }
        }
    } else {
        // Tools without `root` (or non-tool MCP requests) route to the token's default device.
        if !active_devices.iter().any(|d| d == &claims.dev) {
            let _ = state
                .store
                .record_mcp_usage(&claims.sub, UsageOutcome::Offline);
            return Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::device_offline("default authorized device has been revoked"),
            ))
            .into_response();
        }
        (claims.dev.clone(), payload.clone())
    };

    let Some(conn) = state.hub.get_connection(&claims.sub, &target_device_id) else {
        let _ = state
            .store
            .record_mcp_usage(&claims.sub, UsageOutcome::Offline);
        return Json(JsonRpcResponse::err(
            rpc_id,
            JsonRpcError::device_offline(format!(
                "target desktop device '{target_device_id}' is offline"
            )),
        ))
        .into_response();
    };

    let allowed_roots = if claims.roots.is_empty() {
        None
    } else {
        let mut normalized = Vec::new();
        for ar in &claims.roots {
            if let Some((dev, root)) = ar.split_once("::") {
                if dev == target_device_id && !root.is_empty() {
                    normalized.push(root.to_owned());
                }
            } else {
                normalized.push(ar.clone());
            }
        }
        Some(normalized)
    };

    // Ensure forwarded payload keeps JSON-RPC structure intact.
    let _ = &mut forwarded_payload;

    forward_to_device(
        state,
        conn,
        claims.sub,
        target_device_id,
        claims.scope,
        allowed_roots,
        forwarded_payload,
        rpc_id,
        is_notification,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_device(
    state: HubAppState,
    conn: std::sync::Arc<crate::hub::state::ClientConn>,
    user_id: String,
    device_id: String,
    scope: String,
    allowed_roots: Option<Vec<String>>,
    payload: Value,
    rpc_id: JsonRpcId,
    is_notification: bool,
) -> Response {
    let relay_req_id = Uuid::new_v4();
    let (reply_tx, reply_rx) = oneshot::channel();
    if let Err(msg) = state.hub.try_insert_pending(
        relay_req_id,
        PendingCall {
            user_id: user_id.clone(),
            device_id,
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

    let ws_req = WsMessage::McpRequest {
        relay_req_id,
        timeout_ms: MCP_REQUEST_TIMEOUT_MS,
        scope,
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
            let _ = state.store.record_mcp_usage(&user_id, UsageOutcome::Ok);
            StatusCode::ACCEPTED.into_response()
        }
        Ok(Ok(Ok(resp_payload))) => {
            let _ = state.store.record_mcp_usage(&user_id, UsageOutcome::Ok);
            if is_notification {
                StatusCode::ACCEPTED.into_response()
            } else {
                Json(resp_payload).into_response()
            }
        }
        Ok(Ok(Err((code, message)))) => {
            let _ = state.store.record_mcp_usage(&user_id, UsageOutcome::Error);
            Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::new(code, message),
            ))
            .into_response()
        }
        Ok(Err(_)) => {
            let _ = state.store.record_mcp_usage(&user_id, UsageOutcome::Error);
            Json(JsonRpcResponse::err(
                rpc_id,
                JsonRpcError::new(ERR_INTERNAL_ERROR, "relay response channel closed"),
            ))
            .into_response()
        }
        Err(_) => {
            let _ = state.store.record_mcp_usage(&user_id, UsageOutcome::Error);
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
