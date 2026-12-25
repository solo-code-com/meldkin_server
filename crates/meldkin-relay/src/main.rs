//! Entrypoint for `meldkin-relay` cloud server (plus `seed` CLI subcommand).

use std::sync::Arc;

use meldkin_relay::build_router;
use meldkin_relay::config::RelayConfig;
use meldkin_relay::hub::state::RoutingHub;
use meldkin_relay::store::sqlite::SqliteStore;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("seed") {
        run_seed_cli(&args[2..]);
        return;
    }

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

fn run_seed_cli(args: &[String]) {
    if args.len() != 5 {
        eprintln!(
            "Usage: meldkin-relay seed <email> <password> <device_id> <device_name> <device_token>"
        );
        std::process::exit(2);
    }
    let db_path = std::env::var("MELDKIN_DB_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "meldkin-relay.db".to_owned());
    let store = SqliteStore::open(std::path::Path::new(&db_path)).unwrap_or_else(|err| {
        eprintln!("failed to open SQLite store: {err}");
        std::process::exit(1);
    });

    let email = &args[0];
    let password = &args[1];
    let device_id = &args[2];
    let device_name = &args[3];
    let device_token = &args[4];

    let user = match store.authenticate_user(email, password) {
        Ok(u) => u,
        Err(_) => store.create_user(email, password).unwrap_or_else(|err| {
            eprintln!("failed to create user: {err}");
            std::process::exit(1);
        }),
    };

    if let Err(err) = store.register_device(device_id, &user.id, device_name, device_token) {
        eprintln!("failed to register device: {err}");
        std::process::exit(1);
    }

    println!(
        "Seeded user '{}' ({}) and device '{}' ({})",
        user.email, user.id, device_name, device_id
    );
}
