//! In-memory `ActiveConnections` and `PendingRequests` with strict `(user_id, device_id, conn_id)` isolation.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use meldkin_protocol::envelope::WsMessage;
use meldkin_protocol::jsonrpc::ERR_DEVICE_OFFLINE;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

pub type ConnectionKey = (String, String);
pub type PendingResult = Result<Value, (i32, String)>;

/// Maximum concurrent in-flight MCP requests per device connection.
pub const MAX_PENDING_PER_CONN: usize = 64;
/// Maximum concurrent in-flight MCP requests across the relay hub.
pub const MAX_PENDING_GLOBAL: usize = 4096;

/// Live WebSocket connection entry in RAM.
pub struct ClientConn {
    pub conn_id: Uuid,
    pub ws_tx: mpsc::Sender<WsMessage>,
    pub last_pong_ms: AtomicI64,
    pub last_activity_ms: AtomicI64,
    pub disconnect_tx: watch::Sender<bool>,
    pub device_name: String,
}

impl ClientConn {
    pub fn touch_pong(&self) {
        self.last_pong_ms
            .store(now_unix_millis(), Ordering::Relaxed);
    }

    pub fn last_pong_ms(&self) -> i64 {
        self.last_pong_ms.load(Ordering::Relaxed)
    }

    pub fn touch_activity(&self) {
        self.last_activity_ms
            .store(now_unix_millis(), Ordering::Relaxed);
    }

    pub fn last_activity_ms(&self) -> i64 {
        self.last_activity_ms.load(Ordering::Relaxed)
    }

    pub fn trigger_disconnect(&self) {
        let _ = self.disconnect_tx.send(true);
    }

    pub fn subscribe_disconnect(&self) -> watch::Receiver<bool> {
        self.disconnect_tx.subscribe()
    }
}

/// Pending MCP request awaiting a response from a specific `(user_id, device_id, conn_id)`.
pub struct PendingCall {
    pub user_id: String,
    pub device_id: String,
    pub conn_id: Uuid,
    pub reply_tx: oneshot::Sender<PendingResult>,
}

/// In-memory routing hub shared across HTTP and WebSocket handlers.
#[derive(Clone, Default)]
pub struct RoutingHub {
    connections: Arc<RwLock<HashMap<ConnectionKey, Arc<ClientConn>>>>,
    pending: Arc<Mutex<HashMap<Uuid, PendingCall>>>,
}

impl RoutingHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically registers a WebSocket connection while enforcing `max_active_devices_per_user`.
    /// Reconnecting the same `(user_id, device_id)` replaces the old socket.
    pub fn try_register_connection(
        &self,
        user_id: String,
        device_id: String,
        device_name: String,
        max_active_devices_per_user: usize,
    ) -> Result<(Uuid, Arc<ClientConn>, mpsc::Receiver<WsMessage>), &'static str> {
        let conn_id = Uuid::new_v4();
        let (ws_tx, ws_rx) = mpsc::channel(128);
        let (disconnect_tx, _) = watch::channel(false);
        let now = now_unix_millis();
        let conn = Arc::new(ClientConn {
            conn_id,
            ws_tx,
            last_pong_ms: AtomicI64::new(now),
            last_activity_ms: AtomicI64::new(now),
            disconnect_tx,
            device_name,
        });

        let old_conn = {
            let mut guard = self.connections.write().unwrap_or_else(|e| e.into_inner());
            let key = (user_id.clone(), device_id);
            if !guard.contains_key(&key) && max_active_devices_per_user > 0 {
                let active_count = guard.keys().filter(|(u, _)| u == &user_id).count();
                if active_count >= max_active_devices_per_user {
                    return Err("active device limit reached");
                }
            }
            guard.insert(key, Arc::clone(&conn))
        };

        if let Some(old) = old_conn {
            old.trigger_disconnect();
            self.fail_pending_for_conn(old.conn_id, "device reconnected with a new session");
        }

        Ok((conn_id, conn, ws_rx))
    }

    /// Registers a new WebSocket connection without device limit (convenience wrapper).
    pub fn register_connection(
        &self,
        user_id: String,
        device_id: String,
        device_name: String,
    ) -> (Uuid, Arc<ClientConn>, mpsc::Receiver<WsMessage>) {
        self.try_register_connection(user_id, device_id, device_name, 0)
            .expect("unlimited registration cannot fail")
    }

    /// Lists device IDs currently online for `user_id`.
    pub fn list_online_device_ids(&self, user_id: &str) -> HashSet<String> {
        let guard = self.connections.read().unwrap_or_else(|e| e.into_inner());
        guard
            .keys()
            .filter(|(u, _)| u == user_id)
            .map(|(_, d)| d.clone())
            .collect()
    }

    /// Forcefully disconnects an active device WebSocket and fails its in-flight requests.
    pub fn disconnect_device(&self, user_id: &str, device_id: &str) -> bool {
        let removed = {
            let mut guard = self.connections.write().unwrap_or_else(|e| e.into_inner());
            guard.remove(&(user_id.to_owned(), device_id.to_owned()))
        };
        if let Some(conn) = removed {
            conn.trigger_disconnect();
            self.fail_pending_for_conn(conn.conn_id, "device revoked");
            true
        } else {
            false
        }
    }

    /// Removes the connection entry ONLY if `entry.conn_id == closing_conn_id`,
    /// preventing reconnect race conditions from evicting a newer socket.
    pub fn remove_connection_if_matches(
        &self,
        user_id: &str,
        device_id: &str,
        closing_conn_id: Uuid,
    ) -> bool {
        let removed = {
            let mut guard = self.connections.write().unwrap_or_else(|e| e.into_inner());
            let key = (user_id.to_owned(), device_id.to_owned());
            if let Some(existing) = guard.get(&key) {
                if existing.conn_id == closing_conn_id {
                    guard.remove(&key);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };

        self.fail_pending_for_conn(closing_conn_id, "device WebSocket disconnected");
        removed
    }

    /// Looks up an active connection for `(user_id, device_id)`.
    pub fn get_connection(&self, user_id: &str, device_id: &str) -> Option<Arc<ClientConn>> {
        let guard = self.connections.read().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&(user_id.to_owned(), device_id.to_owned()))
            .cloned()
    }

    /// Returns all currently online `(user_id, device_id)` pairs in RAM.
    pub fn online_connection_keys(&self) -> Vec<ConnectionKey> {
        let guard = self.connections.read().unwrap_or_else(|e| e.into_inner());
        guard.keys().cloned().collect()
    }

    /// Records a pending MCP call if global and per-connection limits allow.
    pub fn try_insert_pending(
        &self,
        relay_req_id: Uuid,
        call: PendingCall,
    ) -> Result<(), &'static str> {
        let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_PENDING_GLOBAL {
            return Err("relay pending request capacity exceeded");
        }
        let per_conn = guard.values().filter(|c| c.conn_id == call.conn_id).count();
        if per_conn >= MAX_PENDING_PER_CONN {
            return Err("device concurrent request limit exceeded");
        }
        guard.insert(relay_req_id, call);
        Ok(())
    }

    /// Removes a pending call (e.g. on HTTP timeout).
    pub fn remove_pending(&self, relay_req_id: Uuid) {
        let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&relay_req_id);
    }

    /// Resolves a pending request ONLY if `(user_id, device_id, conn_id)` all match.
    /// Mismatched frames are dropped and logged to prevent cross-tenant injection.
    pub fn resolve_pending_if_matches(
        &self,
        relay_req_id: Uuid,
        user_id: &str,
        device_id: &str,
        conn_id: Uuid,
        result: PendingResult,
    ) -> bool {
        let call = {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let Some(existing) = guard.get(&relay_req_id) else {
                return false;
            };
            if existing.user_id != user_id
                || existing.device_id != device_id
                || existing.conn_id != conn_id
            {
                tracing::warn!(
                    %relay_req_id,
                    expected_conn = %existing.conn_id,
                    actual_conn = %conn_id,
                    "dropped mismatched relay_req_id response (cross-tenant or stale conn_id)"
                );
                return false;
            }
            guard.remove(&relay_req_id)
        };

        if let Some(pending_call) = call {
            let _ = pending_call.reply_tx.send(result);
            true
        } else {
            false
        }
    }

    /// Fails all pending requests associated with `conn_id` immediately with `DEVICE_OFFLINE`.
    pub fn fail_pending_for_conn(&self, conn_id: Uuid, reason: &str) {
        let matching_ids: Vec<Uuid> = {
            let guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .filter_map(|(id, call)| (call.conn_id == conn_id).then_some(*id))
                .collect()
        };

        let mut drained = Vec::with_capacity(matching_ids.len());
        {
            let mut guard = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            for id in matching_ids {
                if let Some(call) = guard.remove(&id) {
                    drained.push(call);
                }
            }
        }

        for call in drained {
            let _ = call
                .reply_tx
                .send(Err((ERR_DEVICE_OFFLINE, reason.to_owned())));
        }
    }
}

pub fn now_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn remove_connection_only_evicts_matching_conn_id() {
        let hub = RoutingHub::new();
        let (conn1, _, _) =
            hub.register_connection("u1".to_owned(), "d1".to_owned(), "pc".to_owned());
        let (conn2, _, _) =
            hub.register_connection("u1".to_owned(), "d1".to_owned(), "pc".to_owned());

        // Stale close of conn1 must NOT evict conn2.
        assert!(!hub.remove_connection_if_matches("u1", "d1", conn1));
        assert_eq!(
            hub.get_connection("u1", "d1")
                .expect("still online")
                .conn_id,
            conn2
        );

        assert!(hub.remove_connection_if_matches("u1", "d1", conn2));
        assert!(hub.get_connection("u1", "d1").is_none());
    }

    #[test]
    fn resolve_pending_rejects_cross_tenant_or_wrong_conn() {
        let hub = RoutingHub::new();
        let (conn_a, _, _) =
            hub.register_connection("user-a".to_owned(), "dev-a".to_owned(), "A".to_owned());
        let (conn_b, _, _) =
            hub.register_connection("user-b".to_owned(), "dev-b".to_owned(), "B".to_owned());

        let req_id = Uuid::new_v4();
        let (tx, mut rx) = oneshot::channel();
        hub.try_insert_pending(
            req_id,
            PendingCall {
                user_id: "user-a".to_owned(),
                device_id: "dev-a".to_owned(),
                conn_id: conn_a,
                reply_tx: tx,
            },
        )
        .expect("insert");

        // User B cannot hijack User A's relay_req_id.
        assert!(!hub.resolve_pending_if_matches(
            req_id,
            "user-b",
            "dev-b",
            conn_b,
            Ok(json!({ "evil": true }))
        ));
        assert!(rx.try_recv().is_err());

        // Matching User A + conn_a succeeds.
        assert!(hub.resolve_pending_if_matches(
            req_id,
            "user-a",
            "dev-a",
            conn_a,
            Ok(json!({ "ok": true }))
        ));
        assert_eq!(rx.try_recv().expect("received").expect("ok")["ok"], true);
    }

    #[tokio::test]
    async fn device_cap_and_disconnect_notify_work() {
        let hub = RoutingHub::new();
        let (_c1, conn1, _rx1) = hub
            .try_register_connection("u1".to_owned(), "d1".to_owned(), "PC1".to_owned(), 1)
            .expect("d1 allowed");
        assert!(hub
            .try_register_connection("u1".to_owned(), "d2".to_owned(), "PC2".to_owned(), 1)
            .is_err());

        let mut rx = conn1.subscribe_disconnect();
        assert!(hub.disconnect_device("u1", "d1"));
        tokio::time::timeout(std::time::Duration::from_millis(200), async {
            if !*rx.borrow() {
                let _ = rx.changed().await;
            }
        })
        .await
        .expect("disconnect watch must fire immediately");
        assert!(*rx.borrow());
        assert!(hub.get_connection("u1", "d1").is_none());
    }
}
