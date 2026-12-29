//! RFC 9728 Protected Resource Metadata and RFC 8414 Authorization Server Metadata.

use std::sync::OnceLock;

use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use crate::oauth::OAuthState;

const ICON_PNG_BYTES: &[u8] = include_bytes!("../../assets/icon.png");

fn logo_data_uri() -> &'static str {
    static DATA_URI: OnceLock<String> = OnceLock::new();
    DATA_URI
        .get_or_init(|| format!("data:image/png;base64,{}", STANDARD.encode(ICON_PNG_BYTES)))
        .as_str()
}

/// `GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-protected-resource/mcp`.
pub async fn protected_resource_metadata(State(state): State<OAuthState>) -> Json<Value> {
    let base = state.config.public_base_url.trim_end_matches('/');
    Json(json!({
        "resource": format!("{base}/mcp"),
        "resource_name": "Meldkin",
        "authorization_servers": [base],
        "scopes_supported": ["mcp:read", "mcp:inbox"],
        "bearer_methods_supported": ["header"],
    }))
}

/// `GET /.well-known/oauth-authorization-server`.
pub async fn authorization_server_metadata(State(state): State<OAuthState>) -> Json<Value> {
    let base = state.config.public_base_url.trim_end_matches('/');
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "logo_uri": logo_data_uri(),
        "scopes_supported": ["mcp:read", "mcp:inbox"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelayConfig;
    use crate::store::sqlite::SqliteStore;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use std::collections::HashSet;
    use std::sync::Arc;
    use tower::ServiceExt;

    #[tokio::test]
    async fn protected_resource_metadata_serves_both_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("relay.db")).expect("open");
        let cfg = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "https://mcp.meldkin.com".to_owned(),
            jwt_secret: "test-secret".to_owned(),
            db_path: tmp.path().join("relay.db"),
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: false,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
        });
        let state = OAuthState {
            config: cfg,
            store,
            hub: crate::hub::state::RoutingHub::new(),
        };
        let app = Router::new()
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
            .with_state(state);

        for path in [
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("resp");
            assert_eq!(resp.status(), StatusCode::OK);
            let body = to_bytes(resp.into_body(), 64 * 1024).await.expect("bytes");
            let val: Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(val["resource"], "https://mcp.meldkin.com/mcp");
            assert_eq!(val["authorization_servers"][0], "https://mcp.meldkin.com");
        }

        let auth_resp = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_body = to_bytes(auth_resp.into_body(), 64 * 1024)
            .await
            .expect("bytes");
        let auth_val: Value = serde_json::from_slice(&auth_body).expect("json");
        let logo_uri = auth_val["logo_uri"].as_str().expect("logo_uri");
        assert!(logo_uri.starts_with("data:image/png;base64,"));
        assert!(logo_uri.len() > 100);
    }
}
