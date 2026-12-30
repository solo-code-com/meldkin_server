//! Entrypoint for `meldkin-relay` cloud server (plus `backup`, `restore`, `seed`, and `create-invite` CLI subcommands).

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
    if args.get(1).map(String::as_str) == Some("backup") {
        run_backup_cli(&args);
        return;
    }
    if args.get(1).map(String::as_str) == Some("restore") {
        run_restore_cli(&args);
        return;
    }
    if args.get(1).map(String::as_str) == Some("seed") {
        run_seed_cli(&args[2..]);
        return;
    }
    if args.get(1).map(String::as_str) == Some("create-invite") {
        run_create_invite_cli(&args[2..]);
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
    let prune_store = store.clone();
    let flush_store = store.clone();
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

    tokio::spawn(async move {
        loop {
            let store = prune_store.clone();
            match tokio::task::spawn_blocking(move || {
                store.prune_expired(meldkin_relay::store::sqlite::now_unix_secs())
            })
            .await
            {
                Ok(Ok(n)) if n > 0 => tracing::info!(rows = n, "pruned expired relay rows"),
                Ok(Ok(_)) => {}
                Ok(Err(err)) => tracing::warn!(error = %err, "prune_expired failed"),
                Err(join_err) => {
                    tracing::warn!(error = %join_err, "prune_expired task join failed")
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let store = flush_store.clone();
            match tokio::task::spawn_blocking(move || store.flush_usage()).await {
                Ok(Ok(n)) if n > 0 => tracing::debug!(rows = n, "flushed mcp usage counters"),
                Ok(Ok(_)) => {}
                Ok(Err(err)) => tracing::warn!(error = %err, "flush_usage failed"),
                Err(join_err) => {
                    tracing::warn!(error = %join_err, "flush_usage task join failed")
                }
            }
        }
    });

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
            "Usage: meldkin-relay seed <email> <password|-> <device_id> <device_name> <device_token>"
        );
        eprintln!(
            "Pass '-' for <password|-> to read the password from stdin so it does not appear in the process list."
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
    let password = if args[1] == "-" {
        let mut line = String::new();
        if let Err(err) = std::io::stdin().read_line(&mut line) {
            eprintln!("failed to read password from stdin: {err}");
            std::process::exit(2);
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_owned();
        if trimmed.is_empty() {
            eprintln!("password read from stdin is empty");
            std::process::exit(2);
        }
        trimmed
    } else {
        args[1].clone()
    };
    let device_id = &args[2];
    let device_name = &args[3];
    let device_token = &args[4];

    let user = match store.authenticate_user(email, &password) {
        Ok(u) => u,
        Err(_) => store.create_user(email, &password).unwrap_or_else(|err| {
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

fn run_create_invite_cli(args: &[String]) {
    let mut max_uses: i64 = 1;
    let mut ttl_days: Option<i64> = Some(14);
    let mut label = String::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--max-uses" => {
                i += 1;
                max_uses = args
                    .get(i)
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|&v| v > 0)
                    .unwrap_or_else(|| {
                        eprintln!("--max-uses requires a positive integer");
                        std::process::exit(2);
                    });
            }
            "--ttl-days" => {
                i += 1;
                let days = args
                    .get(i)
                    .and_then(|v| v.parse::<i64>().ok())
                    .unwrap_or_else(|| {
                        eprintln!("--ttl-days requires an integer (0 for no expiry)");
                        std::process::exit(2);
                    });
                ttl_days = if days <= 0 { None } else { Some(days) };
            }
            "--label" => {
                i += 1;
                label = args.get(i).cloned().unwrap_or_default();
            }
            other => {
                eprintln!("Unknown flag '{other}'. Usage: meldkin-relay create-invite [--max-uses N] [--ttl-days D] [--label L]");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let db_path = std::env::var("MELDKIN_DB_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "meldkin-relay.db".to_owned());
    let store = SqliteStore::open(std::path::Path::new(&db_path)).unwrap_or_else(|err| {
        eprintln!("failed to open SQLite store: {err}");
        std::process::exit(1);
    });

    let raw_code = format!(
        "mk_inv_{}",
        uuid::Uuid::new_v4().to_string().replace('-', "")
    );
    if let Err(err) = store.create_beta_invite(&raw_code, &label, max_uses, ttl_days) {
        eprintln!("failed to create invite: {err}");
        std::process::exit(1);
    }

    println!("Created beta invite (copy once, only SHA-256 hash is stored):");
    println!("{raw_code}");
}

fn load_backup_key_from_env() -> Result<[u8; 32], String> {
    let raw = std::env::var(meldkin_relay::backup::BACKUP_KEY_ENV).map_err(|_| {
        format!(
            "{} environment variable must be set",
            meldkin_relay::backup::BACKUP_KEY_ENV
        )
    })?;
    meldkin_relay::backup::decode_backup_key(&raw).map_err(|err| err.to_string())
}

fn run_backup_cli(args: &[String]) {
    if args.len() != 4 {
        eprintln!("Usage: meldkin-relay backup <db_path> <out_path>");
        std::process::exit(2);
    }
    let key = load_backup_key_from_env().unwrap_or_else(|err| {
        eprintln!("backup failed: {err}");
        std::process::exit(1);
    });
    let db_path = std::path::Path::new(&args[2]);
    let out_path = std::path::Path::new(&args[3]);
    if let Err(err) = meldkin_relay::backup::encrypt_db_snapshot(db_path, out_path, &key) {
        eprintln!("backup failed: {err}");
        std::process::exit(1);
    }
    println!("encrypted backup written to {}", out_path.display());
}

fn run_restore_cli(args: &[String]) {
    if args.len() != 4 {
        eprintln!("Usage: meldkin-relay restore <backup_path> <out_db_path>");
        std::process::exit(2);
    }
    let key = load_backup_key_from_env().unwrap_or_else(|err| {
        eprintln!("restore failed: {err}");
        std::process::exit(1);
    });
    let backup_path = std::path::Path::new(&args[2]);
    let out_db_path = std::path::Path::new(&args[3]);
    if let Err(err) = meldkin_relay::backup::decrypt_db_snapshot(backup_path, out_db_path, &key) {
        eprintln!("restore failed: {err}");
        std::process::exit(1);
    }
    println!("database restored to {}", out_db_path.display());
}
