//! In-memory WebSocket routing hub (`ActiveConnections`, `PendingRequests`, `/ws/client`, `/mcp`).

pub mod mcp_http;
pub mod state;
pub mod ws;

use std::sync::Arc;

use crate::config::RelayConfig;
use crate::hub::state::RoutingHub;
use crate::store::sqlite::SqliteStore;

/// Shared state for WebSocket and MCP HTTP handlers.
#[derive(Clone)]
pub struct HubAppState {
    pub config: Arc<RelayConfig>,
    pub store: SqliteStore,
    pub hub: RoutingHub,
}
