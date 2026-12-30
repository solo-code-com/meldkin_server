//! Dynamic Client Registration (`POST /oauth/register`) with strict `redirect_uris` whitelist.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

use crate::config::RelayConfig;
use crate::hub::rate_limit::extract_client_ip;
use crate::oauth::OAuthState;
use crate::store::sqlite::OAuthClientRecord;

const DCR_RATE_LIMIT_PER_MIN: u32 = 20;
const MAX_REDIRECT_URIS: usize = 10;
const MAX_REDIRECT_URI_CHARS: usize = 2048;
const MAX_CLIENT_NAME_CHARS: usize = 100;

#[derive(Debug, Deserialize)]
pub struct RegisterClientRequest {
    #[serde(default)]
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct RegisterClientResponse {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: &'static str,
    pub grant_types: [&'static str; 2],
    pub response_types: [&'static str; 1],
}

/// Validates a `redirect_uri` against HTTPS + whitelist rules (or loopback when enabled).
pub fn validate_redirect_uri(raw_uri: &str, config: &RelayConfig) -> Result<(), String> {
    let parsed = Url::parse(raw_uri).map_err(|err| format!("invalid redirect_uri: {err}"))?;
    if parsed.fragment().is_some() {
        return Err("redirect_uri must not contain a URL fragment".to_owned());
    }

    let Some(host) = parsed.host_str() else {
        return Err("redirect_uri must include a host".to_owned());
    };
    let host_lower = host.to_ascii_lowercase();
    let is_loopback = matches!(
        host_lower.as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "::1"
    );

    match parsed.scheme() {
        "https" => {
            if is_loopback && config.allow_localhost_redirect {
                return Ok(());
            }
            if is_host_allowed(&host_lower, &config.allowed_redirect_hosts) {
                Ok(())
            } else {
                tracing::warn!(host = %host_lower, "DCR rejected disallowed redirect_uri host");
                Err(format!(
                    "redirect_uri host '{host_lower}' is not in the allowed whitelist"
                ))
            }
        }
        "http" if is_loopback && config.allow_localhost_redirect => Ok(()),
        other => {
            tracing::warn!(scheme = %other, host = %host_lower, "DCR rejected disallowed redirect_uri scheme");
            Err(format!("disallowed redirect_uri scheme '{other}'"))
        }
    }
}

fn is_host_allowed(host_lower: &str, allowed: &std::collections::HashSet<String>) -> bool {
    if allowed.contains(host_lower) {
        return true;
    }
    for pattern in allowed {
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if host_lower == suffix || host_lower.ends_with(&format!(".{suffix}")) {
                return true;
            }
        }
    }
    false
}

/// `POST /oauth/register` handler.
pub async fn register_client(
    State(state): State<OAuthState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RegisterClientRequest>,
) -> Result<(StatusCode, Json<RegisterClientResponse>), (StatusCode, Json<Value>)> {
    let ip = extract_client_ip(&headers);
    if let Err(retry_after) = state
        .rate_limiter
        .check_and_record(&format!("dcr:{ip}"), DCR_RATE_LIMIT_PER_MIN)
    {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "too_many_requests",
                "error_description": "Too many client registrations. Please try again later.",
                "retry_after": retry_after
            })),
        ));
    }

    if req.redirect_uris.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "error": "invalid_redirect_uri", "error_description": "redirect_uris must not be empty" }),
            ),
        ));
    }

    if req.redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "error": "invalid_redirect_uri", "error_description": "too many redirect_uris (max 10)" }),
            ),
        ));
    }

    for uri in &req.redirect_uris {
        if uri.chars().count() > MAX_REDIRECT_URI_CHARS {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(
                    json!({ "error": "invalid_redirect_uri", "error_description": "redirect_uri exceeds maximum length of 2048 characters" }),
                ),
            ));
        }
        if let Err(msg) = validate_redirect_uri(uri, &state.config) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_redirect_uri", "error_description": msg })),
            ));
        }
    }

    let trimmed_name = req.client_name.as_deref().map(str::trim);
    if let Some(name) = trimmed_name {
        if name.chars().count() > MAX_CLIENT_NAME_CHARS {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(
                    json!({ "error": "invalid_client_metadata", "error_description": "client_name must not exceed 100 characters" }),
                ),
            ));
        }
    }

    let client_id = Uuid::new_v4().to_string();
    let client_name = trimmed_name
        .filter(|s| !s.is_empty())
        .unwrap_or("MCP Web Client")
        .to_owned();

    let record = OAuthClientRecord {
        client_id: client_id.clone(),
        client_name: client_name.clone(),
        redirect_uris: req.redirect_uris.clone(),
    };

    state.store.insert_oauth_client(&record).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "server_error", "error_description": err.to_string() })),
        )
    })?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterClientResponse {
            client_id,
            client_name,
            redirect_uris: req.redirect_uris,
            token_endpoint_auth_method: "none",
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::sqlite::SqliteStore;
    use axum::body::Body;
    use axum::http::header::CONTENT_TYPE;
    use axum::http::{Method, Request};
    use axum::routing::post;
    use axum::Router;
    use std::collections::HashSet;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_state(allow_localhost: bool) -> OAuthState {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.keep().join("relay.db");
        let store = SqliteStore::open(&db_path).expect("open");
        let mut allowed = HashSet::new();
        allowed.insert("claude.ai".to_owned());
        let cfg = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "https://mcp.meldkin.com".to_owned(),
            jwt_secret: "test-secret".to_owned(),
            db_path,
            allowed_redirect_hosts: allowed,
            allow_localhost_redirect: allow_localhost,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        OAuthState {
            config: cfg,
            store,
            hub: crate::hub::state::RoutingHub::new(),
            rate_limiter: crate::hub::rate_limit::RateLimiter::new(),
        }
    }

    #[tokio::test]
    async fn dcr_enforces_whitelist_and_https() {
        let app = Router::new()
            .route("/oauth/register", post(register_client))
            .with_state(test_state(false));

        let bad_host = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"client_name":"Evil","redirect_uris":["https://evil.example/cb"]}"#,
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(bad_host).await.expect("resp").status(),
            StatusCode::BAD_REQUEST
        );

        let bad_scheme = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"redirect_uris":["http://127.0.0.1:9999/cb"]}"#,
            ))
            .expect("req");
        assert_eq!(
            app.clone()
                .oneshot(bad_scheme)
                .await
                .expect("resp")
                .status(),
            StatusCode::BAD_REQUEST
        );

        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
            ))
            .expect("req");
        assert_eq!(
            app.oneshot(ok_req).await.expect("resp").status(),
            StatusCode::CREATED
        );

        let mut wildcard_allowed = HashSet::new();
        wildcard_allowed.insert("*.google.com".to_owned());
        let mut cfg = RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "https://mcp.meldkin.com".to_owned(),
            jwt_secret: "test".to_owned(),
            db_path: std::path::PathBuf::from("test.db"),
            allowed_redirect_hosts: wildcard_allowed,
            allow_localhost_redirect: false,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        };
        assert!(
            validate_redirect_uri("https://vertexaisearch.cloud.google.com/oauth/cb", &cfg).is_ok()
        );
        assert!(validate_redirect_uri("https://google.com.evil.example/cb", &cfg).is_err());
        cfg.allow_localhost_redirect = true;
        assert!(validate_redirect_uri("http://127.0.0.1:8080/cb", &cfg).is_ok());
    }

    #[tokio::test]
    async fn dcr_rate_limits_per_ip_on_21st_request() {
        let app = Router::new()
            .route("/oauth/register", post(register_client))
            .with_state(test_state(false));

        for i in 0..20 {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/oauth/register")
                .header(CONTENT_TYPE, "application/json")
                .header("cf-connecting-ip", "203.0.113.10")
                .body(Body::from(
                    r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
                ))
                .expect("req");
            let resp = app.clone().oneshot(req).await.expect("resp");
            assert_eq!(resp.status(), StatusCode::CREATED, "request {i} failed");
        }

        let limited_req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header(CONTENT_TYPE, "application/json")
            .header("cf-connecting-ip", "203.0.113.10")
            .body(Body::from(
                r#"{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}"#,
            ))
            .expect("req");
        let limited_resp = app.oneshot(limited_req).await.expect("resp");
        assert_eq!(limited_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn dcr_rejects_oversized_redirect_uris_and_long_client_name() {
        let app = Router::new()
            .route("/oauth/register", post(register_client))
            .with_state(test_state(false));

        let uris: Vec<String> = (0..11)
            .map(|i| format!("https://claude.ai/cb/{i}"))
            .collect();
        let too_many_uris_body = serde_json::json!({
            "client_name": "Claude",
            "redirect_uris": uris,
        })
        .to_string();
        let too_many_req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(too_many_uris_body))
            .expect("req");
        assert_eq!(
            app.clone()
                .oneshot(too_many_req)
                .await
                .expect("resp")
                .status(),
            StatusCode::BAD_REQUEST
        );

        let long_name = "a".repeat(101);
        let long_name_body = serde_json::json!({
            "client_name": long_name,
            "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
        })
        .to_string();
        let long_name_req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/register")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(long_name_body))
            .expect("req");
        assert_eq!(
            app.oneshot(long_name_req).await.expect("resp").status(),
            StatusCode::BAD_REQUEST
        );
    }
}
