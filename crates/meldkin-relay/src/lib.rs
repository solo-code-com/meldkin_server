//! Meldkin Cloud Relay library: configuration, SQLite store, OAuth 2.1, and RAM routing hub.

pub mod config;
pub mod hub;
pub mod oauth;
pub mod store;

use std::sync::Arc;

use axum::routing::{get, post};
use axum::Router;

use crate::config::RelayConfig;
use crate::hub::mcp_http::mcp_http_handler;
use crate::hub::state::RoutingHub;
use crate::hub::ws::ws_client_handler;
use crate::hub::HubAppState;
use crate::oauth::authorize::{get_authorize, post_authorize};
use crate::oauth::dcr::register_client;
use crate::oauth::metadata::{authorization_server_metadata, protected_resource_metadata};
use crate::oauth::token::post_token;
use crate::oauth::OAuthState;
use crate::store::sqlite::SqliteStore;

/// Builds the complete `meldkin-relay` Axum router (OAuth 2.1, DCR, WS hub, and `/mcp`).
pub fn build_router(config: Arc<RelayConfig>, store: SqliteStore, hub: RoutingHub) -> Router {
    let oauth_state = OAuthState {
        config: Arc::clone(&config),
        store: store.clone(),
    };
    let hub_state = HubAppState { config, store, hub };

    let oauth_router = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/oauth/register", post(register_client))
        .route("/oauth/authorize", get(get_authorize).post(post_authorize))
        .route("/oauth/token", post(post_token))
        .with_state(oauth_state);

    let hub_router = Router::new()
        .route("/ws/client", get(ws_client_handler))
        .route("/mcp", post(mcp_http_handler))
        .with_state(hub_state);

    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .merge(oauth_router)
        .merge(hub_router)
}
