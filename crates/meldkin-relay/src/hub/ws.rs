//! WebSocket client endpoint (`GET /ws/client`) with device token auth and heartbeat.

use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{State, WebSocketUpgrade};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use meldkin_protocol::envelope::WsMessage;

use crate::hub::state::now_unix_millis;
use crate::hub::HubAppState;

const HEARTBEAT_INTERVAL_SECS: u64 = 20;
const HEARTBEAT_TIMEOUT_MS: i64 = 50_000;

/// `GET /ws/client`: authenticates `Authorization: Bearer {device_token}` + `X-Device-Id`
/// against SQLite SHA-256 `token_hash` and upgrades to WebSocket.
pub async fn ws_client_handler(
    State(state): State<HubAppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(token) = extract_bearer_token(&headers) else {
        return (StatusCode::UNAUTHORIZED, "missing bearer device token").into_response();
    };
    let Some(device_id) = headers
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
    else {
        return (StatusCode::UNAUTHORIZED, "missing x-device-id header").into_response();
    };

    let Ok(device) = state.store.verify_device_token(&device_id, &token) else {
        return (StatusCode::UNAUTHORIZED, "invalid device credentials").into_response();
    };

    ws.on_upgrade(move |socket| {
        handle_ws_socket(socket, state, device.user_id, device.id, device.name)
    })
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

async fn handle_ws_socket(
    socket: WebSocket,
    state: HubAppState,
    user_id: String,
    device_id: String,
    device_name: String,
) {
    let (conn_id, conn, mut out_rx) =
        state
            .hub
            .register_connection(user_id.clone(), device_id.clone(), device_name);
    tracing::info!(%conn_id, user_id = %user_id, device_id = %device_id, "device WebSocket connected");

    let (mut ws_sink, mut ws_stream) = socket.split();
    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let Ok(encoded) = serde_json::to_string(&msg) else {
                continue;
            };
            if ws_sink.send(Message::Text(encoded.into())).await.is_err() {
                break;
            }
        }
        let _ = ws_sink.close().await;
    });

    let mut ping_interval = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
    ping_interval.tick().await;

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                let now = now_unix_millis();
                if now - conn.last_pong_ms() > HEARTBEAT_TIMEOUT_MS {
                    tracing::warn!(%conn_id, "device heartbeat timed out; closing WebSocket");
                    break;
                }
                if conn.ws_tx.send(WsMessage::Ping { ts: now }).await.is_err() {
                    break;
                }
            }
            frame = ws_stream.next() => {
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(msg) = serde_json::from_str::<WsMessage>(&text) {
                            match msg {
                                WsMessage::Pong { .. } | WsMessage::DeviceStatus { .. } => {
                                    conn.touch_pong();
                                }
                                WsMessage::McpResponse { relay_req_id, payload } => {
                                    conn.touch_pong();
                                    state.hub.resolve_pending_if_matches(
                                        relay_req_id,
                                        &user_id,
                                        &device_id,
                                        conn_id,
                                        Ok(payload),
                                    );
                                }
                                WsMessage::Error {
                                    relay_req_id: Some(req_id),
                                    code,
                                    message,
                                } => {
                                    conn.touch_pong();
                                    state.hub.resolve_pending_if_matches(
                                        req_id,
                                        &user_id,
                                        &device_id,
                                        conn_id,
                                        Err((code, message)),
                                    );
                                }
                                WsMessage::Ping { ts } => {
                                    conn.touch_pong();
                                    let _ = conn.ws_tx.try_send(WsMessage::Pong { ts });
                                }
                                WsMessage::McpRequest { .. } | WsMessage::Error { relay_req_id: None, .. } => {}
                            }
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        conn.touch_pong();
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        break;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) => {
                        break;
                    }
                }
            }
        }
    }

    state
        .hub
        .remove_connection_if_matches(&user_id, &device_id, conn_id);
    drop(conn);
    let _ = writer.await;
    tracing::info!(%conn_id, user_id = %user_id, device_id = %device_id, "device WebSocket disconnected");
}
