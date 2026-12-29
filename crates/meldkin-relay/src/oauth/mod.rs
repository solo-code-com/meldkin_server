//! OAuth 2.1, RFC 9728 metadata, DCR, Consent, and PKCE S256 token issuance.

pub mod authorize;
pub mod dcr;
pub mod metadata;
pub mod token;

use std::sync::Arc;

use crate::config::RelayConfig;
use crate::hub::rate_limit::RateLimiter;
use crate::hub::state::RoutingHub;
use crate::store::sqlite::SqliteStore;

/// Shared state for OAuth HTTP handlers.
#[derive(Clone)]
pub struct OAuthState {
    pub config: Arc<RelayConfig>,
    pub store: SqliteStore,
    pub hub: RoutingHub,
    pub rate_limiter: RateLimiter,
}
