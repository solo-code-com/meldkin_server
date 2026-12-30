//! RFC 9728 Protected Resource Metadata and RFC 8414 Authorization Server Metadata.

use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};

use crate::oauth::token::jwks_json;
use crate::oauth::OAuthState;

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
        "jwks_uri": format!("{base}/.well-known/jwks.json"),
        "logo_uri": "https://lh3.googleusercontent.com/d/1I-CtIdrnJwL0RK_gvoikas-0RO4yhNCa",
        "scopes_supported": ["mcp:read", "mcp:inbox"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
}

/// `GET /.well-known/jwks.json`.
pub async fn jwks_handler(State(state): State<OAuthState>) -> Json<Value> {
    Json(jwks_json(&state.config.jwt_secret))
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
            admin_totp_secret: None,
        });
        let state = OAuthState {
            config: cfg,
            store,
            hub: crate::hub::state::RoutingHub::new(),
            rate_limiter: crate::hub::rate_limit::RateLimiter::new(),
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
            .route("/.well-known/jwks.json", get(jwks_handler))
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
            .clone()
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
        assert_eq!(
            auth_val["jwks_uri"],
            "https://mcp.meldkin.com/.well-known/jwks.json"
        );
        let logo_uri = auth_val["logo_uri"].as_str().expect("logo_uri");
        assert_eq!(
            logo_uri,
            "https://lh3.googleusercontent.com/d/1I-CtIdrnJwL0RK_gvoikas-0RO4yhNCa"
        );

        let jwks_resp = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/jwks.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(jwks_resp.status(), StatusCode::OK);
        let jwks_body = to_bytes(jwks_resp.into_body(), 64 * 1024)
            .await
            .expect("bytes");
        let jwks_val: Value = serde_json::from_slice(&jwks_body).expect("json");
        assert_eq!(jwks_val["keys"][0]["kty"], "OKP");
        assert_eq!(jwks_val["keys"][0]["crv"], "Ed25519");
        assert_eq!(jwks_val["keys"][0]["alg"], "EdDSA");
    }
}
