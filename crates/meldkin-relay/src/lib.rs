//! Meldkin Cloud Relay library: configuration, SQLite store, OAuth 2.1, and RAM routing hub.

pub mod account;
pub mod admin;
pub mod backup;
pub mod config;
pub mod feedback;
pub mod hub;
pub mod oauth;
pub mod store;

use std::sync::Arc;
use std::time::Instant;

use axum::extract::{DefaultBodyLimit, Request};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;

use crate::account::{
    get_account, get_beta_register, get_login, get_pair, post_beta_register, post_change_password,
    post_create_device, post_delete_device, post_login, post_logout, post_pair, post_pair_confirm,
    post_reactivate_device, post_revoke_device, AccountState,
};
use crate::admin::{
    get_admin_audit, get_admin_dashboard, get_admin_login, post_admin_create_invite,
    post_admin_delete_feedback, post_admin_feedback_status, post_admin_login, post_admin_logout,
    post_admin_reset_user_password, post_admin_set_user_plan, AdminState,
};
use crate::config::RelayConfig;
use crate::feedback::{post_feedback, FeedbackState};
use crate::hub::mcp_http::mcp_http_handler;
use crate::hub::rate_limit::RateLimiter;
use crate::hub::state::RoutingHub;
use crate::hub::ws::ws_client_handler;
use crate::hub::HubAppState;
use crate::oauth::authorize::{get_authorize, post_authorize};
use crate::oauth::dcr::register_client;
use crate::oauth::metadata::{
    authorization_server_metadata, jwks_handler, protected_resource_metadata,
};
use crate::oauth::token::post_token;
use crate::oauth::OAuthState;
use crate::store::sqlite::SqliteStore;

const MAX_REQUEST_BODY_BYTES: usize = 512 * 1024;

/// Builds the complete `meldkin-relay` Axum router (OAuth 2.1, DCR, WS hub, and `/mcp`).
pub fn build_router(config: Arc<RelayConfig>, store: SqliteStore, hub: RoutingHub) -> Router {
    let rate_limiter = RateLimiter::new();
    let oauth_state = OAuthState {
        config: Arc::clone(&config),
        store: store.clone(),
        hub: hub.clone(),
        rate_limiter: rate_limiter.clone(),
    };
    let hub_state = HubAppState {
        config: Arc::clone(&config),
        store: store.clone(),
        hub: hub.clone(),
        rate_limiter: rate_limiter.clone(),
    };
    let account_state = AccountState {
        config: Arc::clone(&config),
        store: store.clone(),
        hub: hub.clone(),
        auth_limiter: rate_limiter.clone(),
    };
    let feedback_state = FeedbackState {
        config: Arc::clone(&config),
        store: store.clone(),
        limiter: rate_limiter.clone(),
    };
    let admin_state = AdminState {
        config,
        store,
        hub,
        auth_limiter: rate_limiter,
    };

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
        .route("/.well-known/jwks.json", get(jwks_handler))
        .route("/oauth/register", post(register_client))
        .route("/oauth/authorize", get(get_authorize).post(post_authorize))
        .route("/oauth/token", post(post_token))
        .with_state(oauth_state);

    let hub_router = Router::new()
        .route("/ws/client", get(ws_client_handler))
        .route("/mcp", post(mcp_http_handler))
        .with_state(hub_state);

    let account_router = Router::new()
        .route(
            "/beta/register",
            get(get_beta_register).post(post_beta_register),
        )
        .route("/account/login", get(get_login).post(post_login))
        .route("/account/logout", post(post_logout))
        .route("/account", get(get_account))
        .route("/account/password", post(post_change_password))
        .route("/account/pair", get(get_pair).post(post_pair))
        .route("/account/pair/confirm", post(post_pair_confirm))
        .route("/account/devices", post(post_create_device))
        .route(
            "/account/devices/{device_id}/revoke",
            post(post_revoke_device),
        )
        .route(
            "/account/devices/{device_id}/reactivate",
            post(post_reactivate_device),
        )
        .route(
            "/account/devices/{device_id}/delete",
            post(post_delete_device),
        )
        .with_state(account_state);

    let feedback_router = Router::new()
        .route("/api/feedback", post(post_feedback))
        .with_state(feedback_state);

    let admin_router = Router::new()
        .route("/admin/login", get(get_admin_login).post(post_admin_login))
        .route("/admin/logout", post(post_admin_logout))
        .route("/admin", get(get_admin_dashboard))
        .route("/admin/audit", get(get_admin_audit))
        .route("/admin/invites", post(post_admin_create_invite))
        .route(
            "/admin/feedback/{id}/status",
            post(post_admin_feedback_status),
        )
        .route(
            "/admin/feedback/{id}/delete",
            post(post_admin_delete_feedback),
        )
        .route(
            "/admin/users/{user_id}/plan",
            post(post_admin_set_user_plan),
        )
        .route(
            "/admin/users/{user_id}/reset-password",
            post(post_admin_reset_user_password),
        )
        .with_state(admin_state);

    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/version", get(version_info))
        .route("/favicon.ico", get(serve_favicon_ico))
        .route("/icon.png", get(serve_icon_png))
        .route("/apple-touch-icon.png", get(serve_icon_png))
        .route("/assets/portal.css", get(serve_portal_css))
        .route("/assets/admin.css", get(serve_admin_css))
        .route("/assets/authorize.css", get(serve_authorize_css))
        .route("/assets/pair.js", get(serve_pair_js))
        .merge(oauth_router)
        .merge(hub_router)
        .merge(account_router)
        .merge(feedback_router)
        .merge(admin_router)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn(http_access_log))
        .layer(middleware::from_fn(security_headers))
}

const ICON_ICO_BYTES: &[u8] = include_bytes!("../assets/icon.ico");
const ICON_PNG_BYTES: &[u8] = include_bytes!("../assets/icon.png");

async fn serve_favicon_ico() -> Response {
    serve_icon_bytes(ICON_ICO_BYTES, "image/x-icon")
}

async fn serve_icon_png() -> Response {
    serve_icon_bytes(ICON_PNG_BYTES, "image/png")
}

fn serve_icon_bytes(bytes: &'static [u8], content_type: &'static str) -> Response {
    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    resp
}

async fn serve_portal_css() -> Response {
    serve_asset_text(crate::account::PORTAL_CSS, "text/css; charset=utf-8")
}

async fn serve_admin_css() -> Response {
    serve_asset_text(crate::admin::ADMIN_CSS, "text/css; charset=utf-8")
}

async fn serve_authorize_css() -> Response {
    serve_asset_text(
        crate::oauth::authorize::AUTHORIZE_CSS,
        "text/css; charset=utf-8",
    )
}

async fn serve_pair_js() -> Response {
    serve_asset_text(
        crate::account::PAIR_AUTOSUBMIT_JS,
        "application/javascript; charset=utf-8",
    )
}

fn serve_asset_text(body: &'static str, content_type: &'static str) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    resp
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(STRICT_TRANSPORT_SECURITY)
        .or_insert(HeaderValue::from_static(
            "max-age=31536000; includeSubDomains",
        ));
    headers
        .entry(X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    headers
        .entry(HeaderName::from_static("permissions-policy"))
        .or_insert(HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=()",
        ));
    headers
        .entry(X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    headers
        .entry(CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'; object-src 'none'",
        ));
    resp
}

async fn http_access_log(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let started = Instant::now();
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    let latency_ms = started.elapsed().as_millis() as u64;
    tracing::info!(%method, path = %path, status, latency_ms, "http request");
    resp
}

async fn version_info() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "commit": option_env!("MELDKIN_BUILD_COMMIT").unwrap_or("unknown"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn version_endpoint_reports_version_and_commit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("relay-version-test.db");
        let store = SqliteStore::open(&db_path).expect("open sqlite");
        let config = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "http://127.0.0.1:0".to_owned(),
            jwt_secret: "test-secret-key".to_owned(),
            db_path,
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: true,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let app = build_router(config, store, RoutingHub::new());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/version")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        assert!(json["commit"].is_string());
    }

    #[tokio::test]
    async fn mcp_rejects_oversized_request_body() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("relay-body-limit-test.db");
        let store = SqliteStore::open(&db_path).expect("open sqlite");
        let config = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "http://127.0.0.1:0".to_owned(),
            jwt_secret: "test-secret-key".to_owned(),
            db_path,
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: true,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let app = build_router(config, store, RoutingHub::new());
        let oversized = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "ping",
            "params": { "pad": "a".repeat(600 * 1024) },
        })
        .to_string();
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(oversized))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn healthz_includes_security_headers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("relay-headers-test.db");
        let store = SqliteStore::open(&db_path).expect("open sqlite");
        let config = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "http://127.0.0.1:0".to_owned(),
            jwt_secret: "test-secret-key".to_owned(),
            db_path,
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: true,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let app = build_router(config, store, RoutingHub::new());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let headers = resp.headers();
        assert!(headers
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("max-age=31536000")));
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert!(headers.get("permissions-policy").is_some());
        assert_eq!(
            headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY")
        );
        let csp = headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .expect("content-security-policy header");
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    #[tokio::test]
    async fn static_css_and_js_assets_are_served_with_expected_content_types() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("relay-assets-test.db");
        let store = SqliteStore::open(&db_path).expect("open sqlite");
        let config = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "http://127.0.0.1:0".to_owned(),
            jwt_secret: "test-secret-key".to_owned(),
            db_path,
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: true,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let app = build_router(config, store, RoutingHub::new());

        let css_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/portal.css")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(css_resp.status(), StatusCode::OK);
        assert!(css_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/css")));

        let js_resp = app
            .oneshot(
                Request::builder()
                    .uri("/assets/pair.js")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(js_resp.status(), StatusCode::OK);
        assert!(js_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("javascript")));
    }
}
