//! Entrypoint for `meldkin-relay` cloud server.

use std::sync::Arc;

use meldkin_relay::build_router;
use meldkin_relay::config::RelayConfig;
use meldkin_relay::hub::state::RoutingHub;
use meldkin_relay::store::sqlite::SqliteStore;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = match RelayConfig::from_env() {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            tracing::error!(error = %err, "invalid relay configuration");
            std::process::exit(1);
        }
    };

    let store = match SqliteStore::open(&config.db_path) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "failed to open SQLite store");
            std::process::exit(1);
        }
    };

    let hub = RoutingHub::new();
    let app = build_router(Arc::clone(&config), store, hub);

    let listener = match TcpListener::bind(&config.bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(bind_addr = %config.bind_addr, error = %err, "failed to bind relay");
            std::process::exit(1);
        }
    };

    tracing::info!(
        bind_addr = %config.bind_addr,
        public_base_url = %config.public_base_url,
        "meldkin-relay listening"
    );

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutdown signal received; stopping meldkin-relay");
        })
        .await
    {
        tracing::error!(error = %err, "relay server error");
        std::process::exit(1);
    }
}
