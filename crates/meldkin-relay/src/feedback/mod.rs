//! User feedback submission endpoint (`POST /api/feedback`) with multi-layer anti-spam.

use std::sync::Arc;

use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::RelayConfig;
use crate::hub::rate_limit::{extract_client_ip, RateLimiter};
use crate::store::sqlite::{FeedbackSubmitOutcome, NewFeedbackInput, SqliteStore};

const MAX_TITLE_CHARS: usize = 120;
const MIN_TITLE_CHARS: usize = 5;
const MAX_MESSAGE_CHARS: usize = 2000;
const MIN_MESSAGE_CHARS: usize = 15;
const MAX_META_CHARS: usize = 40;
const AUTH_LIMIT_PER_MIN: u32 = 3;
const UNLIMITED_SERVICE_LIMIT_PER_MIN: u32 = 30;
const ANON_LIMIT_PER_MIN: u32 = 2;

/// Shared state for `/api/feedback`.
#[derive(Clone)]
pub struct FeedbackState {
    pub config: Arc<RelayConfig>,
    pub store: SqliteStore,
    pub limiter: RateLimiter,
}

#[derive(Debug, Deserialize)]
pub struct SubmitFeedbackRequest {
    pub category: String,
    pub title: String,
    pub message: String,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub os: String,
    /// Honeypot field: real clients leave this empty.
    #[serde(default)]
    pub website: String,
}

#[derive(Debug, Serialize)]
struct FeedbackCreatedResponse {
    status: &'static str,
    id: String,
}

#[derive(Debug, Serialize)]
struct FeedbackErrorResponse {
    error: String,
}

/// `POST /api/feedback` — accepts bug reports and feature requests with anti-spam protections.
pub async fn post_feedback(
    State(state): State<FeedbackState>,
    headers: HeaderMap,
    Json(req): Json<SubmitFeedbackRequest>,
) -> Response {
    if !req.website.trim().is_empty() {
        // Silently accept honeypot triggers without persisting.
        return json_response(
            StatusCode::OK,
            serde_json::json!({ "status": "accepted" }),
            None,
        );
    }

    let category = req.category.trim().to_ascii_lowercase();
    if category != "feature" && category != "bug" {
        return error_json(
            StatusCode::BAD_REQUEST,
            "Category must be 'feature' or 'bug'.",
            None,
        );
    }

    let title = req.title.trim();
    let title_len = title.chars().count();
    if !(MIN_TITLE_CHARS..=MAX_TITLE_CHARS).contains(&title_len) {
        return error_json(
            StatusCode::BAD_REQUEST,
            "Title must be between 5 and 120 characters.",
            None,
        );
    }

    let message = req.message.trim();
    let msg_len = message.chars().count();
    if !(MIN_MESSAGE_CHARS..=MAX_MESSAGE_CHARS).contains(&msg_len) {
        return error_json(
            StatusCode::BAD_REQUEST,
            "Description must be between 15 and 2000 characters.",
            None,
        );
    }

    let app_version: String = req
        .app_version
        .trim()
        .chars()
        .take(MAX_META_CHARS)
        .collect();
    let os: String = req.os.trim().chars().take(MAX_META_CHARS).collect();

    let (user_id, device_id) = match authenticate_optional_device(&state.store, &headers) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    let client_ip = extract_client_ip(&headers);
    let ip_hash = sha256_hex(&format!("{}|{client_ip}", state.config.jwt_secret));

    if let Some(uid) = user_id.as_deref() {
        let is_unlimited = state.store.is_user_unlimited(uid).unwrap_or(false);
        // Free-tier enforces 3 req/min; Unlimited bypasses Free-tier quota but keeps a
        // service-level anti-flood cap (30 req/min) to protect SQLite from runaway loops.
        let per_min_limit = if is_unlimited {
            UNLIMITED_SERVICE_LIMIT_PER_MIN
        } else {
            AUTH_LIMIT_PER_MIN
        };
        if let Err(retry_after) = state
            .limiter
            .check_and_record(&format!("fb:user:{uid}"), per_min_limit)
        {
            return error_json(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many feedback submissions. Please wait a moment.",
                Some(retry_after),
            );
        }
        if let Err(retry_after) = state
            .limiter
            .check_and_record(&format!("fb:ip:{ip_hash}"), per_min_limit * 2)
        {
            return error_json(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many feedback submissions from this network.",
                Some(retry_after),
            );
        }
    } else if let Err(retry_after) = state
        .limiter
        .check_and_record(&format!("fb:ip:{ip_hash}"), ANON_LIMIT_PER_MIN)
    {
        return error_json(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many feedback submissions. Please wait a moment.",
            Some(retry_after),
        );
    }

    let content_hash = sha256_hex(&format!(
        "{category}\n{}\n{}",
        title.to_ascii_lowercase(),
        message.to_ascii_lowercase()
    ));

    let input = NewFeedbackInput {
        user_id,
        device_id,
        ip_hash,
        category,
        title: title.to_owned(),
        message: message.to_owned(),
        content_hash,
        app_version,
        os,
    };

    match state.store.submit_feedback_atomic(&input) {
        Ok(FeedbackSubmitOutcome::Created(id)) => {
            tracing::info!(
                category = %input.category,
                authenticated = input.user_id.is_some(),
                "feedback submission stored"
            );
            json_response(
                StatusCode::CREATED,
                serde_json::to_value(FeedbackCreatedResponse {
                    status: "created",
                    id,
                })
                .unwrap_or_default(),
                None,
            )
        }
        Ok(FeedbackSubmitOutcome::Duplicate) => error_json(
            StatusCode::CONFLICT,
            "Duplicate feedback already submitted recently.",
            None,
        ),
        Ok(FeedbackSubmitOutcome::QuotaExceeded) => error_json(
            StatusCode::TOO_MANY_REQUESTS,
            "Daily feedback limit reached. Please try again tomorrow.",
            Some(3600),
        ),
        Err(err) => {
            tracing::error!(error = %err, "failed to store feedback");
            error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to save feedback.",
                None,
            )
        }
    }
}

#[allow(clippy::result_large_err)]
fn authenticate_optional_device(
    store: &SqliteStore,
    headers: &HeaderMap,
) -> Result<(Option<String>, Option<String>), Response> {
    let auth_header = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    let device_header = headers
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (auth_header, device_header) {
        (None, None) => Ok((None, None)),
        (Some(auth), Some(dev_id)) => {
            let Some(token) = auth
                .strip_prefix("Bearer ")
                .or_else(|| auth.strip_prefix("bearer "))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(error_json(
                    StatusCode::UNAUTHORIZED,
                    "Invalid Authorization header.",
                    None,
                ));
            };
            match store.verify_device_token(dev_id, token) {
                Ok(dev) => Ok((Some(dev.user_id), Some(dev.id))),
                Err(_) => Err(error_json(
                    StatusCode::UNAUTHORIZED,
                    "Invalid or revoked device credentials.",
                    None,
                )),
            }
        }
        _ => Err(error_json(
            StatusCode::UNAUTHORIZED,
            "Both Authorization and X-Device-Id headers are required when authenticating.",
            None,
        )),
    }
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn error_json(status: StatusCode, msg: &str, retry_after: Option<u64>) -> Response {
    json_response(
        status,
        serde_json::to_value(FeedbackErrorResponse {
            error: msg.to_owned(),
        })
        .unwrap_or_default(),
        retry_after,
    )
}

fn json_response(
    status: StatusCode,
    value: serde_json::Value,
    retry_after: Option<u64>,
) -> Response {
    let mut resp = (status, Json(value)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(secs) = retry_after {
        if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::body::Body;
    use axum::http::Request;
    use std::collections::HashSet;
    use tower::ServiceExt;

    fn make_config(db_path: std::path::PathBuf) -> Arc<RelayConfig> {
        Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "https://mcp.meldkin.com".to_owned(),
            jwt_secret: uuid::Uuid::new_v4().to_string(),
            db_path,
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: false,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        })
    }

    #[tokio::test]
    async fn feedback_endpoint_validates_authenticates_and_rate_limits() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("fb.db");
        let store = SqliteStore::open(&db_path).expect("open");
        let user = store
            .create_user("user@meldkin.dev", "strongpass123")
            .expect("user");
        store
            .register_device("dev-fb-1", &user.id, "Desktop", "tok-fb-1")
            .expect("dev");

        let app = build_router(
            make_config(db_path),
            store.clone(),
            crate::hub::state::RoutingHub::new(),
        );

        // 1. Invalid device token -> 401
        let resp_401 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/feedback")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer wrong-tok")
                    .header("x-device-id", "dev-fb-1")
                    .body(Body::from(
                        r#"{"category":"bug","title":"Crash on start","message":"Detailed crash steps here for testing."}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_401.status(), StatusCode::UNAUTHORIZED);

        // 2. Honeypot triggers silent 200 without storing
        let resp_hp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/feedback")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"category":"bug","title":"Spam bot","message":"Buy spam links now please.","website":"http://spam.example"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_hp.status(), StatusCode::OK);
        assert_eq!(store.load_admin_stats(&[]).unwrap().feedback_items.len(), 0);

        // 3. Valid authenticated submission -> 201
        let resp_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/feedback")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer tok-fb-1")
                    .header("x-device-id", "dev-fb-1")
                    .header("cf-connecting-ip", "203.0.113.10")
                    .body(Body::from(
                        r#"{"category":"feature","title":"Add dark mode","message":"Would love an extra contrast preset in settings.","app_version":"0.1.4","os":"windows"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_ok.status(), StatusCode::CREATED);

        // 4. Duplicate submission -> 409
        let resp_dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/feedback")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer tok-fb-1")
                    .header("x-device-id", "dev-fb-1")
                    .header("cf-connecting-ip", "203.0.113.10")
                    .body(Body::from(
                        r#"{"category":"feature","title":"Add dark mode","message":"Would love an extra contrast preset in settings."}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_dup.status(), StatusCode::CONFLICT);

        // 5. Burst rate limit (3/min for auth) -> 4th request gets 429 + Retry-After
        let resp_2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/feedback")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer tok-fb-1")
                    .header("x-device-id", "dev-fb-1")
                    .header("cf-connecting-ip", "203.0.113.10")
                    .body(Body::from(
                        r#"{"category":"bug","title":"Second bug report","message":"Another valid bug report description here."}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_2.status(), StatusCode::CREATED);

        let resp_429 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/feedback")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer tok-fb-1")
                    .header("x-device-id", "dev-fb-1")
                    .header("cf-connecting-ip", "203.0.113.10")
                    .body(Body::from(
                        r#"{"category":"bug","title":"Fourth burst item","message":"Should be rate limited by sliding window."}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp_429.headers().contains_key(RETRY_AFTER));
    }
}
