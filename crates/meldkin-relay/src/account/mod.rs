//! Self-serve Beta Registration (`/beta/register`) and Account Portal (`/account/*`).

use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, RETRY_AFTER,
    SET_COOKIE, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::config::RelayConfig;
use crate::hub::rate_limit::{extract_client_ip, RateLimiter};
use crate::hub::state::RoutingHub;
use crate::store::sqlite::{now_unix_secs, DeviceStatusRecord, PairConfirmOutcome, SqliteStore};

const SESSION_COOKIE_NAME: &str = "meldkin_acct_session";
const CSRF_COOKIE_NAME: &str = "meldkin_acct_csrf";
const SESSION_TTL_SECS: i64 = 24 * 60 * 60;
const CSRF_TTL_SECS: i64 = 60 * 60;
const AUTH_RATE_LIMIT_PER_MIN: u32 = 10;
const AUTH_IP_RATE_LIMIT_PER_MIN: u32 = 20;
const MIN_PASSWORD_LEN: usize = 10;

/// Shared state for Beta onboarding and Account Portal handlers.
#[derive(Clone)]
pub struct AccountState {
    pub config: Arc<RelayConfig>,
    pub store: SqliteStore,
    pub hub: RoutingHub,
    pub auth_limiter: RateLimiter,
}

#[derive(Debug, Deserialize)]
pub struct NextQuery {
    #[serde(default)]
    pub next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BetaRegisterForm {
    pub invite_code: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub next: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub next: String,
}

#[derive(Debug, Deserialize)]
pub struct PairQuery {
    pub device_id: String,
    pub device_name: String,
    pub callback: String,
    pub state: String,
    #[serde(default)]
    pub pair_v: Option<u8>,
}

#[derive(Debug, Deserialize)]
pub struct PairForm {
    pub device_id: String,
    pub device_name: String,
    pub callback: String,
    pub state: String,
    #[serde(default)]
    pub pair_v: Option<u8>,
    #[serde(default)]
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct CsrfOnlyForm {
    #[serde(default)]
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateDeviceForm {
    pub device_name: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub csrf_token: String,
}

/// `GET /beta/register`
pub async fn get_beta_register(
    State(state): State<AccountState>,
    Query(q): Query<NextQuery>,
) -> Response {
    if !state.config.beta_signup_enabled {
        return plain_no_store(StatusCode::FORBIDDEN, "beta signup is currently disabled");
    }
    let next = sanitize_next_path(q.next.as_deref().unwrap_or("/account"));
    let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, "anon");
    let html = render_register_html(&csrf_token, next, None);
    html_response(StatusCode::OK, html, &[csrf_cookie])
}

/// `POST /beta/register`
pub async fn post_beta_register(
    State(state): State<AccountState>,
    headers: HeaderMap,
    Form(form): Form<BetaRegisterForm>,
) -> Response {
    if !state.config.beta_signup_enabled {
        return plain_no_store(StatusCode::FORBIDDEN, "beta signup is currently disabled");
    }
    let next = sanitize_next_path(&form.next).to_owned();

    if !verify_csrf_cookie(&headers, &state.config.jwt_secret, "anon", &form.csrf_token) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }

    if let Err(retry_after) = check_auth_rate_limits(&state.auth_limiter, &headers, &form.email) {
        return too_many_requests_html(retry_after);
    }

    if form.password.len() < MIN_PASSWORD_LEN {
        let html = render_register_html(
            &form.csrf_token,
            &next,
            Some("Password must be at least 10 characters."),
        );
        return html_response(StatusCode::BAD_REQUEST, html, &[]);
    }

    let store_clone = state.store.clone();
    let invite = form.invite_code.clone();
    let email = form.email.clone();
    let password = form.password.clone();
    let res = tokio::task::spawn_blocking(move || {
        store_clone.register_user_with_invite(&invite, &email, &password)
    })
    .await;

    match res {
        Ok(Ok(user)) => {
            let session_gen = state
                .store
                .user_session_gen(&user.id)
                .unwrap_or(None)
                .unwrap_or(1);
            let session_cookie = issue_session_cookie(&state.config, &user.id, session_gen);
            redirect_with_cookies(&next, &[session_cookie])
        }
        Ok(Err(_)) => {
            let html = render_register_html(
                &form.csrf_token,
                &next,
                Some("Invalid, expired, or exhausted invite code, or email already registered."),
            );
            html_response(StatusCode::BAD_REQUEST, html, &[])
        }
        Err(_) => plain_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            "registration task failed",
        ),
    }
}

/// `GET /account/login`
pub async fn get_login(State(state): State<AccountState>, Query(q): Query<NextQuery>) -> Response {
    let next = sanitize_next_path(q.next.as_deref().unwrap_or("/account"));
    let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, "anon");
    let html = render_login_html(&csrf_token, next, None, state.config.beta_signup_enabled);
    html_response(StatusCode::OK, html, &[csrf_cookie])
}

/// `POST /account/login`
pub async fn post_login(
    State(state): State<AccountState>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    if !verify_csrf_cookie(&headers, &state.config.jwt_secret, "anon", &form.csrf_token) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }
    let next = sanitize_next_path(&form.next).to_owned();

    if let Err(retry_after) = check_auth_rate_limits(&state.auth_limiter, &headers, &form.email) {
        return too_many_requests_html(retry_after);
    }

    let key = format!(
        "login:{}|{}",
        extract_client_ip(&headers),
        form.email.trim().to_ascii_lowercase()
    );
    let now = now_unix_secs();
    let remaining = state.store.login_lock_remaining(&key, now).unwrap_or(0);
    if remaining > 0 {
        return too_many_requests_html(remaining as u64);
    }

    let store_clone = state.store.clone();
    let email = form.email.clone();
    let password = form.password.clone();
    let res =
        tokio::task::spawn_blocking(move || store_clone.authenticate_user(&email, &password)).await;

    match res {
        Ok(Ok(user)) => {
            let _ = state.store.clear_login_failures(&key);
            let _ = state
                .store
                .append_audit_event(&user.id, "account.login", "");
            let session_gen = state
                .store
                .user_session_gen(&user.id)
                .unwrap_or(None)
                .unwrap_or(1);
            let session_cookie = issue_session_cookie(&state.config, &user.id, session_gen);
            redirect_with_cookies(&next, &[session_cookie])
        }
        Ok(Err(_)) => {
            let _ = state.store.record_login_failure(&key, now);
            let html = render_login_html(
                &form.csrf_token,
                &next,
                Some("Invalid email or password."),
                state.config.beta_signup_enabled,
            );
            html_response(StatusCode::UNAUTHORIZED, html, &[])
        }
        Err(_) => plain_no_store(StatusCode::INTERNAL_SERVER_ERROR, "login task failed"),
    }
}

/// `POST /account/logout`
pub async fn post_logout(
    State(state): State<AccountState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if let Some(user_id) = verify_session_user(&state.store, &state.config.jwt_secret, &headers) {
        if !verify_csrf_cookie(
            &headers,
            &state.config.jwt_secret,
            &user_id,
            &form.csrf_token,
        ) {
            return plain_no_store(StatusCode::FORBIDDEN, "invalid CSRF token");
        }
    }
    let cleared = clear_session_cookie(&state.config);
    redirect_with_cookies("/account/login", &[cleared])
}

/// `GET /account`
pub async fn get_account(State(state): State<AccountState>, headers: HeaderMap) -> Response {
    let Some(user_id) = verify_existing_session_user(&state, &headers) else {
        let cleared = clear_session_cookie(&state.config);
        return redirect_with_cookies("/account/login", &[cleared]);
    };
    let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, &user_id);
    render_account_page(&state, &user_id, &csrf_token, None, None, &[csrf_cookie])
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordForm {
    csrf_token: String,
    current_password: String,
    new_password: String,
    confirm_password: String,
}

/// `POST /account/password`
pub async fn post_change_password(
    State(state): State<AccountState>,
    headers: HeaderMap,
    Form(form): Form<ChangePasswordForm>,
) -> Response {
    let Some(user_id) = verify_existing_session_user(&state, &headers) else {
        let cleared = clear_session_cookie(&state.config);
        return redirect_with_cookies("/account/login", &[cleared]);
    };
    if !verify_csrf_cookie(
        &headers,
        &state.config.jwt_secret,
        &user_id,
        &form.csrf_token,
    ) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }

    let (next_csrf, csrf_cookie) = issue_csrf_cookie(&state.config, &user_id);
    if form.new_password.len() < 8 || form.new_password.len() > 128 {
        return render_account_page(
            &state,
            &user_id,
            &next_csrf,
            None,
            Some((false, "New password must be 8 to 128 characters.")),
            &[csrf_cookie],
        );
    }
    if form.new_password != form.confirm_password {
        return render_account_page(
            &state,
            &user_id,
            &next_csrf,
            None,
            Some((false, "New password and confirmation do not match.")),
            &[csrf_cookie],
        );
    }

    let store_clone = state.store.clone();
    let uid_clone = user_id.clone();
    let cur = form.current_password.clone();
    let next = form.new_password.clone();
    let res = tokio::task::spawn_blocking(move || {
        store_clone.change_user_password(&uid_clone, &cur, &next)
    })
    .await;

    match res {
        Ok(Ok(())) => {
            let _ = state
                .store
                .append_audit_event(&user_id, "account.password_change", &user_id);
            let new_gen = state
                .store
                .user_session_gen(&user_id)
                .ok()
                .flatten()
                .unwrap_or(1);
            let session_cookie = issue_session_cookie(&state.config, &user_id, new_gen);
            render_account_page(
                &state,
                &user_id,
                &next_csrf,
                None,
                Some((true, "Password updated successfully.")),
                &[csrf_cookie, session_cookie],
            )
        }
        Ok(Err(_)) => render_account_page(
            &state,
            &user_id,
            &next_csrf,
            None,
            Some((false, "Current password is incorrect.")),
            &[csrf_cookie],
        ),
        Err(_) => render_account_page(
            &state,
            &user_id,
            &next_csrf,
            None,
            Some((false, "Failed to update password.")),
            &[csrf_cookie],
        ),
    }
}

/// `POST /account/devices`
pub async fn post_create_device(
    State(state): State<AccountState>,
    headers: HeaderMap,
    Form(form): Form<CreateDeviceForm>,
) -> Response {
    let Some(user_id) = verify_session_user(&state.store, &state.config.jwt_secret, &headers)
    else {
        return redirect_with_cookies("/account/login", &[]);
    };
    if !verify_csrf_cookie(
        &headers,
        &state.config.jwt_secret,
        &user_id,
        &form.csrf_token,
    ) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }

    let device_name = form.device_name.trim().to_owned();
    if device_name.is_empty() || device_name.len() > 64 {
        return plain_no_store(StatusCode::BAD_REQUEST, "device_name must be 1..=64 chars");
    }

    let device_id = if form.device_id.trim().is_empty() {
        Uuid::new_v4().to_string()
    } else {
        let candidate = form.device_id.trim();
        if candidate.len() > 64
            || !candidate
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return plain_no_store(StatusCode::BAD_REQUEST, "invalid device_id format");
        }
        candidate.to_owned()
    };

    let raw_token = generate_hex_token(32);
    if state
        .store
        .register_device(&device_id, &user_id, &device_name, &raw_token)
        .is_err()
    {
        return plain_no_store(
            StatusCode::BAD_REQUEST,
            "failed to register device (device_id may already exist)",
        );
    }

    let (next_csrf, csrf_cookie) = issue_csrf_cookie(&state.config, &user_id);
    render_account_page(
        &state,
        &user_id,
        &next_csrf,
        Some((&device_id, &device_name, &raw_token)),
        None,
        &[csrf_cookie],
    )
}

/// `POST /account/devices/{device_id}/revoke`
pub async fn post_revoke_device(
    State(state): State<AccountState>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(user_id) = verify_session_user(&state.store, &state.config.jwt_secret, &headers)
    else {
        return redirect_with_cookies("/account/login", &[]);
    };
    if !verify_csrf_cookie(
        &headers,
        &state.config.jwt_secret,
        &user_id,
        &form.csrf_token,
    ) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }

    if state.store.revoke_device(&user_id, &device_id).is_err() {
        return plain_no_store(StatusCode::INTERNAL_SERVER_ERROR, "failed to revoke device");
    }
    let _ = state
        .store
        .append_audit_event(&user_id, "device.revoke", &device_id);
    state.hub.disconnect_device(&user_id, &device_id);
    redirect_with_cookies("/account", &[])
}

/// `POST /account/devices/{device_id}/reactivate`
pub async fn post_reactivate_device(
    State(state): State<AccountState>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(user_id) = verify_session_user(&state.store, &state.config.jwt_secret, &headers)
    else {
        return redirect_with_cookies("/account/login", &[]);
    };
    if !verify_csrf_cookie(
        &headers,
        &state.config.jwt_secret,
        &user_id,
        &form.csrf_token,
    ) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }

    if state.store.reactivate_device(&user_id, &device_id).is_err() {
        return plain_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to reactivate device",
        );
    }
    let _ = state
        .store
        .append_audit_event(&user_id, "device.reactivate", &device_id);
    redirect_with_cookies("/account", &[])
}

/// `POST /account/devices/{device_id}/delete`
pub async fn post_delete_device(
    State(state): State<AccountState>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let Some(user_id) = verify_session_user(&state.store, &state.config.jwt_secret, &headers)
    else {
        return redirect_with_cookies("/account/login", &[]);
    };
    if !verify_csrf_cookie(
        &headers,
        &state.config.jwt_secret,
        &user_id,
        &form.csrf_token,
    ) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }

    if state
        .store
        .delete_revoked_device(&user_id, &device_id)
        .is_err()
    {
        return plain_no_store(StatusCode::INTERNAL_SERVER_ERROR, "failed to remove device");
    }
    let _ = state
        .store
        .append_audit_event(&user_id, "device.delete", &device_id);
    redirect_with_cookies("/account", &[])
}

/// `GET /account/pair`: 1-click pairing entry point opened by `meldkin-desktop`.
pub async fn get_pair(
    State(state): State<AccountState>,
    headers: HeaderMap,
    Query(q): Query<PairQuery>,
) -> Response {
    if q.pair_v != Some(2) {
        return html_response(
            StatusCode::UPGRADE_REQUIRED,
            render_pair_upgrade_required_html(),
            &[],
        );
    }
    if let Err(msg) = validate_pair_params(&q.device_id, &q.device_name, &q.callback, &q.state) {
        return plain_no_store(StatusCode::BAD_REQUEST, msg);
    }

    let Some(user_id) = verify_existing_session_user(&state, &headers) else {
        let mut pair_url = Url::parse("https://local.invalid/account/pair").expect("valid base");
        pair_url
            .query_pairs_mut()
            .append_pair("device_id", q.device_id.trim())
            .append_pair("device_name", q.device_name.trim())
            .append_pair("callback", q.callback.trim())
            .append_pair("pair_v", "2")
            .append_pair("state", q.state.trim());
        let next_path = format!("/account/pair?{}", pair_url.query().unwrap_or_default());
        let mut login_url = Url::parse("https://local.invalid/account/login").expect("valid base");
        login_url.query_pairs_mut().append_pair("next", &next_path);
        let target = format!("/account/login?{}", login_url.query().unwrap_or_default());
        let cleared = clear_session_cookie(&state.config);
        return redirect_with_cookies(&target, &[cleared]);
    };

    let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, &user_id);
    let html = render_pair_confirm_html(
        q.device_id.trim(),
        q.device_name.trim(),
        q.callback.trim(),
        q.state.trim(),
        &csrf_token,
    );
    html_response(StatusCode::OK, html, &[csrf_cookie])
}

/// `POST /account/pair`: upserts/rotates the device token and posts it back to `127.0.0.1:<port>/pair/callback`.
pub async fn post_pair(
    State(state): State<AccountState>,
    headers: HeaderMap,
    Form(form): Form<PairForm>,
) -> Response {
    if form.pair_v != Some(2) {
        return html_response(
            StatusCode::UPGRADE_REQUIRED,
            render_pair_upgrade_required_html(),
            &[],
        );
    }
    let Some(user_id) = verify_existing_session_user(&state, &headers) else {
        let cleared = clear_session_cookie(&state.config);
        return redirect_with_cookies("/account/login", &[cleared]);
    };
    if !verify_csrf_cookie(
        &headers,
        &state.config.jwt_secret,
        &user_id,
        &form.csrf_token,
    ) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }
    if let Err(msg) = validate_pair_params(
        &form.device_id,
        &form.device_name,
        &form.callback,
        &form.state,
    ) {
        return plain_no_store(StatusCode::BAD_REQUEST, msg);
    }

    let device_id = form.device_id.trim();
    let device_name = form.device_name.trim();
    let raw_token = generate_hex_token(32);

    let pair_id =
        match state
            .store
            .begin_device_pairing(device_id, &user_id, device_name, &raw_token, 300)
        {
            Ok(id) => id,
            Err(crate::store::sqlite::StoreError::InvalidCredential) => {
                return plain_no_store(
                    StatusCode::CONFLICT,
                    "failed to pair device (device_id belongs to another account)",
                );
            }
            Err(crate::store::sqlite::StoreError::NotFound(_)) => {
                return plain_no_store(
                    StatusCode::FORBIDDEN,
                    "device is revoked; reactivate or remove it in your account first",
                );
            }
            Err(_) => {
                return plain_no_store(StatusCode::INTERNAL_SERVER_ERROR, "failed to pair device");
            }
        };
    let html = render_pair_postback_html(
        form.callback.trim(),
        form.state.trim(),
        &raw_token,
        &pair_id,
    );
    html_response(StatusCode::OK, html, &[])
}

#[derive(Debug, Deserialize)]
pub struct PairConfirmRequest {
    pub pair_id: String,
    pub device_id: String,
    pub device_token: String,
}

/// `POST /account/pair/confirm`: finalizes a pending pairing once Desktop has saved the new token.
pub async fn post_pair_confirm(
    State(state): State<AccountState>,
    Json(req): Json<PairConfirmRequest>,
) -> Response {
    let pair_id = req.pair_id.trim();
    let device_id = req.device_id.trim();
    let device_token = req.device_token.trim();
    if pair_id.is_empty() || device_id.is_empty() || device_token.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": "pair_id, device_id, and device_token are required" }),
        );
    }

    match state
        .store
        .confirm_device_pairing(pair_id, device_id, device_token)
    {
        Ok(PairConfirmOutcome::Confirmed) => {
            json_no_store(StatusCode::OK, serde_json::json!({ "status": "confirmed" }))
        }
        Ok(PairConfirmOutcome::AlreadyConfirmed) => json_no_store(
            StatusCode::OK,
            serde_json::json!({ "status": "already_confirmed" }),
        ),
        Ok(PairConfirmOutcome::NotFound) => json_no_store(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "pending pairing not found" }),
        ),
        Ok(PairConfirmOutcome::InvalidCredential) => json_no_store(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({ "error": "invalid pairing credential" }),
        ),
        Ok(PairConfirmOutcome::Expired) => json_no_store(
            StatusCode::GONE,
            serde_json::json!({ "error": "pairing session expired" }),
        ),
        Ok(PairConfirmOutcome::Revoked) => json_no_store(
            StatusCode::FORBIDDEN,
            serde_json::json!({ "error": "device is revoked" }),
        ),
        Ok(PairConfirmOutcome::Conflict) => json_no_store(
            StatusCode::CONFLICT,
            serde_json::json!({ "error": "device_id belongs to another account or pairing was superseded" }),
        ),
        Err(_) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "failed to confirm pairing" }),
        ),
    }
}

fn json_no_store(status: StatusCode, value: serde_json::Value) -> Response {
    let mut resp = (status, Json(value)).into_response();
    apply_security_headers(resp.headers_mut(), &[]);
    resp
}

fn validate_pair_params(
    device_id: &str,
    device_name: &str,
    callback: &str,
    pair_state: &str,
) -> Result<(), &'static str> {
    let id = device_id.trim();
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid device_id");
    }
    let name = device_name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err("device_name must be 1..=64 chars");
    }
    let st = pair_state.trim();
    if st.len() < 16 || st.len() > 128 || !st.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("invalid state");
    }
    if !is_valid_pair_callback(callback.trim()) {
        return Err("callback must be http://127.0.0.1:<port>/pair/callback or localhost");
    }
    Ok(())
}

fn is_valid_pair_callback(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost"))
        && url.port().is_some()
        && url.path() == "/pair/callback"
        && url.query().is_none()
        && url.fragment().is_none()
}

fn sanitize_next_path(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed == "/account" || trimmed.starts_with("/account/pair?") {
        trimmed
    } else {
        "/account"
    }
}

fn render_account_page(
    state: &AccountState,
    user_id: &str,
    csrf_token: &str,
    created_device: Option<(&str, &str, &str)>,
    password_notice: Option<(bool, &str)>,
    cookies: &[String],
) -> Response {
    let devices = state
        .store
        .list_user_devices_with_status(user_id)
        .unwrap_or_default();
    let online_ids = state.hub.list_online_device_ids(user_id);
    let mcp_endpoint = format!("{}/mcp", state.config.public_base_url.trim_end_matches('/'));
    let html = render_account_html(
        &mcp_endpoint,
        csrf_token,
        &devices,
        &online_ids,
        created_device,
        password_notice,
    );
    html_response(StatusCode::OK, html, cookies)
}

fn check_auth_rate_limits(
    limiter: &RateLimiter,
    headers: &HeaderMap,
    email: &str,
) -> Result<(), u64> {
    let ip = extract_client_ip(headers);
    limiter.check_and_record(&format!("ip:{ip}"), AUTH_IP_RATE_LIMIT_PER_MIN)?;
    let norm_email = email.trim().to_ascii_lowercase();
    limiter.check_and_record(&format!("{ip}|{norm_email}"), AUTH_RATE_LIMIT_PER_MIN)?;
    Ok(())
}

pub(crate) fn issue_session_cookie(
    config: &RelayConfig,
    user_id: &str,
    session_gen: i64,
) -> String {
    let exp = now_unix_secs() + SESSION_TTL_SECS;
    let sig = hmac_sha256_b64(
        &config.jwt_secret,
        &format!("sess|{user_id}|{exp}|{session_gen}"),
    );
    let secure = secure_attr(&config.public_base_url);
    format!(
        "{SESSION_COOKIE_NAME}={user_id}.{exp}.{session_gen}.{sig}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}{secure}"
    )
}

fn clear_session_cookie(config: &RelayConfig) -> String {
    let secure = secure_attr(&config.public_base_url);
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
}

fn verify_existing_session_user(state: &AccountState, headers: &HeaderMap) -> Option<String> {
    let uid = verify_session_user(&state.store, &state.config.jwt_secret, headers)?;
    match state.store.get_user_by_id(&uid) {
        Ok(Some(_)) => Some(uid),
        _ => None,
    }
}

pub(crate) fn verify_session_user(
    store: &SqliteStore,
    secret: &str,
    headers: &HeaderMap,
) -> Option<String> {
    let (uid, gen) = verify_session_cookie(headers, secret)?;
    if store.user_session_gen(&uid).ok().flatten() == Some(gen) {
        Some(uid)
    } else {
        None
    }
}

pub(crate) fn verify_session_cookie(headers: &HeaderMap, secret: &str) -> Option<(String, i64)> {
    let raw = extract_cookie(headers, SESSION_COOKIE_NAME)?;
    let mut parts = raw.splitn(4, '.');
    let (user_id, exp_str, gen_str, sig) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let exp = exp_str.parse::<i64>().ok()?;
    let session_gen = gen_str.parse::<i64>().ok()?;
    if exp <= now_unix_secs() || user_id.is_empty() {
        return None;
    }
    let expected = hmac_sha256_b64(secret, &format!("sess|{user_id}|{exp}|{session_gen}"));
    if sig.len() == expected.len() && bool::from(sig.as_bytes().ct_eq(expected.as_bytes())) {
        Some((user_id.to_owned(), session_gen))
    } else {
        None
    }
}

fn issue_csrf_cookie(config: &RelayConfig, subject: &str) -> (String, String) {
    let csrf_token = generate_hex_token(32);
    let exp = now_unix_secs() + CSRF_TTL_SECS;
    let sig = hmac_sha256_b64(
        &config.jwt_secret,
        &format!("csrf|{subject}|{csrf_token}|{exp}"),
    );
    let secure = secure_attr(&config.public_base_url);
    let cookie = format!(
        "{CSRF_COOKIE_NAME}={csrf_token}.{exp}.{sig}; HttpOnly; SameSite=Lax; Path=/; Max-Age={CSRF_TTL_SECS}{secure}"
    );
    (csrf_token, cookie)
}

fn verify_csrf_cookie(headers: &HeaderMap, secret: &str, subject: &str, form_csrf: &str) -> bool {
    if form_csrf.trim().is_empty() {
        return false;
    }
    let Some(raw) = extract_cookie(headers, CSRF_COOKIE_NAME) else {
        return false;
    };
    let mut parts = raw.splitn(3, '.');
    let (Some(cookie_csrf), Some(exp_str), Some(sig)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(exp) = exp_str.parse::<i64>() else {
        return false;
    };
    if exp <= now_unix_secs() {
        return false;
    }
    if cookie_csrf.len() != form_csrf.len()
        || !bool::from(cookie_csrf.as_bytes().ct_eq(form_csrf.as_bytes()))
    {
        return false;
    }
    let expected = hmac_sha256_b64(secret, &format!("csrf|{subject}|{cookie_csrf}|{exp}"));
    sig.len() == expected.len() && bool::from(sig.as_bytes().ct_eq(expected.as_bytes()))
}

fn secure_attr(public_base_url: &str) -> &'static str {
    if public_base_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(s) = val.to_str() else { continue };
        for pair in s.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_owned());
                }
            }
        }
    }
    None
}

fn hmac_sha256_b64(secret: &str, msg: &str) -> String {
    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    let key_hash = Sha256::digest(secret.as_bytes());
    for (i, b) in key_hash.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg.as_bytes());
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    URL_SAFE_NO_PAD.encode(outer.finalize())
}

fn generate_hex_token(num_bytes: usize) -> String {
    let mut bytes = vec![0_u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(num_bytes * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn apply_security_headers(headers: &mut HeaderMap, cookies: &[String]) {
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for c in cookies {
        if let Ok(val) = HeaderValue::from_str(c) {
            headers.append(SET_COOKIE, val);
        }
    }
}

fn html_response(status: StatusCode, html: String, cookies: &[String]) -> Response {
    let mut resp = (status, html).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    apply_security_headers(headers, cookies);
    resp
}

fn redirect_with_cookies(location: &str, cookies: &[String]) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    let headers = resp.headers_mut();
    if let Ok(loc) = HeaderValue::from_str(location) {
        headers.insert(LOCATION, loc);
    }
    apply_security_headers(headers, cookies);
    resp
}

fn plain_no_store(status: StatusCode, msg: &str) -> Response {
    let mut resp = (status, msg.to_owned()).into_response();
    apply_security_headers(resp.headers_mut(), &[]);
    resp
}

fn too_many_requests_html(retry_after: u64) -> Response {
    let mut resp = plain_no_store(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts. Please wait and try again.",
    );
    if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) const PORTAL_CSS: &str = r#"
:root{--bg:#09090b;--card:#111114;--elev:#18181b;--border:rgba(244,244,245,.08);--border-s:#27272a;--text:#f4f4f5;--muted:#a1a1aa;--emerald:#10b981;--emerald-bg:rgba(16,185,129,.14);--red:#ef4444;--red-bg:rgba(239,68,68,.14)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:14px;line-height:1.5;padding:32px 16px}
.auth-wrap{max-width:440px;margin:0 auto}
.wrap{max-width:880px;margin:0 auto}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:18px}
.brand-tight{margin-bottom:0}
.logo{width:32px;height:32px;border-radius:8px;background:var(--emerald-bg);border:1px solid rgba(16,185,129,.35);color:var(--emerald);display:grid;place-items:center}
.brand-name{font-weight:600;font-size:16px;letter-spacing:-.01em}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:22px;margin-bottom:16px}
.notice{border-color:rgba(16,185,129,.45);background:linear-gradient(180deg,rgba(16,185,129,.08),var(--card))}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
h2,h3{margin:0 0 10px;font-weight:600;letter-spacing:-.01em}
p,ol{margin:0 0 12px;color:var(--muted)}
ol{padding-left:20px}
li{margin-bottom:6px}
label{display:flex;flex-direction:column;gap:5px;margin-bottom:12px;font-size:13px;color:var(--muted)}
input{width:100%;padding:9px 11px;border-radius:6px;border:1px solid var(--border-s);background:var(--bg);color:var(--text);font-size:13px}
.form-row{display:grid;grid-template-columns:1fr 1fr auto;gap:10px;align-items:center}
button{padding:9px 14px;border-radius:6px;border:1px solid transparent;background:var(--emerald);color:#022c22;font-weight:600;font-size:13px;cursor:pointer}
.btn-full{width:100%}
button.secondary{background:var(--elev);color:var(--text);border-color:var(--border-s)}
button.danger{background:var(--red-bg);color:var(--red);border-color:rgba(239,68,68,.35)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;background:var(--bg);border:1px solid var(--border);padding:3px 7px;border-radius:5px;color:var(--emerald);word-break:break-all}
.err{background:var(--red-bg);border:1px solid rgba(239,68,68,.35);color:#fca5a5;padding:9px 12px;border-radius:8px;margin-bottom:12px;font-size:13px}
a{color:var(--emerald);text-decoration:none}
a:hover{text-decoration:underline}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--border);font-size:13px}
th{color:var(--muted);font-size:12px;font-weight:500}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--border-s);background:var(--elev);color:var(--muted)}
.pill.on{color:var(--emerald);background:var(--emerald-bg);border-color:rgba(16,185,129,.35)}
.pill.rev{color:var(--red);background:var(--red-bg);border-color:rgba(239,68,68,.35)}
.inline-form{display:inline}
.inline-form-gap{margin-left:6px}
.note-gap{margin-top:14px;margin-bottom:0}
.msg-ok{color:#6ee7b7;font-size:13px}
.msg-err{color:#fca5a5;font-size:13px}
@media(max-width:640px){.form-row{grid-template-columns:1fr}}
"#;

pub(crate) const PAIR_AUTOSUBMIT_JS: &str = "document.getElementById('pair-form').submit();\n";

const LOGO_SVG: &str = r#"<div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19V5l8 7 8-7v14"/></svg></div>"#;

fn render_register_html(csrf_token: &str, next: &str, error_msg: Option<&str>) -> String {
    let esc_csrf = html_escape(csrf_token);
    let esc_next = html_escape(next);
    let err_html = error_msg
        .map(|m| format!(r#"<p class="err">{}</p>"#, html_escape(m)))
        .unwrap_or_default();
    let mut login_url = Url::parse("https://local.invalid/account/login").expect("valid base");
    if next != "/account" {
        login_url.query_pairs_mut().append_pair("next", next);
    }
    let esc_login_href = html_escape(&format!(
        "/account/login{}",
        login_url
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default()
    ));
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/png" href="/icon.png"><title>Meldkin Beta Registration</title>
<link rel="stylesheet" href="/assets/portal.css">
</head>
<body><div class="auth-wrap">
<div class="brand">{LOGO_SVG}<span class="brand-name">Meldkin Cloud Relay</span></div>
<div class="card">
<h2>Meldkin Beta Sign Up</h2>
<p>Zero-payload MCP relay for your local workspace.</p>
{err_html}
<form method="post" action="/beta/register">
  <input type="hidden" name="csrf_token" value="{esc_csrf}">
  <input type="hidden" name="next" value="{esc_next}">
  <label>Invite Code<input type="text" name="invite_code" required></label>
  <label>Email<input type="email" name="email" required></label>
  <label>Password (min 10 chars)<input type="password" name="password" minlength="10" required></label>
  <button type="submit" class="btn-full">Create Beta Account</button>
</form>
<p class="note-gap"><a href="{esc_login_href}">Already have an account? Sign in</a></p>
</div></div></body></html>"#
    )
}

fn render_login_html(
    csrf_token: &str,
    next: &str,
    error_msg: Option<&str>,
    beta_enabled: bool,
) -> String {
    let esc_csrf = html_escape(csrf_token);
    let esc_next = html_escape(next);
    let err_html = error_msg
        .map(|m| format!(r#"<p class="err">{}</p>"#, html_escape(m)))
        .unwrap_or_default();
    let signup_link = if beta_enabled {
        let mut reg_url = Url::parse("https://local.invalid/beta/register").expect("valid base");
        if next != "/account" {
            reg_url.query_pairs_mut().append_pair("next", next);
        }
        let esc_reg_href = html_escape(&format!(
            "/beta/register{}",
            reg_url.query().map(|q| format!("?{q}")).unwrap_or_default()
        ));
        format!(
            r#"<p class="note-gap"><a href="{esc_reg_href}">Have an invite code? Register here</a></p>"#
        )
    } else {
        String::new()
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/png" href="/icon.png"><title>Meldkin Sign In</title>
<link rel="stylesheet" href="/assets/portal.css">
</head>
<body><div class="auth-wrap">
<div class="brand">{LOGO_SVG}<span class="brand-name">Meldkin Cloud Relay</span></div>
<div class="card">
<h2>Meldkin Account Sign In</h2>
{err_html}
<form method="post" action="/account/login">
  <input type="hidden" name="csrf_token" value="{esc_csrf}">
  <input type="hidden" name="next" value="{esc_next}">
  <label>Email<input type="email" name="email" required></label>
  <label>Password<input type="password" name="password" required></label>
  <button type="submit" class="btn-full">Sign In</button>
</form>
{signup_link}
</div></div></body></html>"#
    )
}

fn render_pair_confirm_html(
    device_id: &str,
    device_name: &str,
    callback: &str,
    pair_state: &str,
    csrf_token: &str,
) -> String {
    let esc_id = html_escape(device_id);
    let esc_name = html_escape(device_name);
    let esc_cb = html_escape(callback);
    let esc_state = html_escape(pair_state);
    let esc_csrf = html_escape(csrf_token);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/png" href="/icon.png"><title>Pair Desktop Device</title>
<link rel="stylesheet" href="/assets/portal.css">
</head>
<body><div class="auth-wrap">
<div class="brand">{LOGO_SVG}<span class="brand-name">Meldkin Cloud Relay</span></div>
<div class="card">
<h2>Connect Desktop Client</h2>
<p>Approve pairing for device <strong>{esc_name}</strong> (<code>{esc_id}</code>) to send a fresh device token directly to your local Meldkin app.</p>
<form method="post" action="/account/pair">
  <input type="hidden" name="csrf_token" value="{esc_csrf}">
  <input type="hidden" name="device_id" value="{esc_id}">
  <input type="hidden" name="device_name" value="{esc_name}">
  <input type="hidden" name="callback" value="{esc_cb}">
  <input type="hidden" name="pair_v" value="2">
  <input type="hidden" name="state" value="{esc_state}">
  <button type="submit" class="btn-full">Approve &amp; Connect</button>
</form>
</div></div></body></html>"#
    )
}

fn render_pair_upgrade_required_html() -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/png" href="/icon.png"><title>Desktop Update Required</title>
<link rel="stylesheet" href="/assets/portal.css">
</head>
<body><div class="auth-wrap">
<div class="brand">{LOGO_SVG}<span class="brand-name">Meldkin Cloud Relay</span></div>
<div class="card">
<h2>Meldkin Desktop Update Required</h2>
<p class="err">This version of Meldkin Desktop does not support two-phase pairing confirmation.</p>
<p>Please update Meldkin Desktop (open Settings &rarr; Check for Updates, or download the latest release from GitHub) and try pairing again. Your existing device connection remains unchanged.</p>
</div></div></body></html>"#
    )
}

fn render_pair_postback_html(
    callback: &str,
    pair_state: &str,
    raw_token: &str,
    pair_id: &str,
) -> String {
    let esc_cb = html_escape(callback);
    let esc_state = html_escape(pair_state);
    let esc_tok = html_escape(raw_token);
    let esc_pair_id = html_escape(pair_id);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/png" href="/icon.png"><title>Completing Pairing</title>
<link rel="stylesheet" href="/assets/portal.css">
</head>
<body><div class="auth-wrap">
<div class="brand">{LOGO_SVG}<span class="brand-name">Meldkin Cloud Relay</span></div>
<div class="card notice">
<h2>Device Approved</h2>
<p>Returning the token to your local Meldkin Desktop client...</p>
<form id="pair-form" method="post" action="{esc_cb}">
  <input type="hidden" name="state" value="{esc_state}">
  <input type="hidden" name="device_token" value="{esc_tok}">
  <input type="hidden" name="pair_id" value="{esc_pair_id}">
  <button type="submit" class="btn-full">Complete Connection</button>
</form>
</div></div>
<script src="/assets/pair.js"></script>
</body></html>"#
    )
}

fn render_account_html(
    mcp_endpoint: &str,
    csrf_token: &str,
    devices: &[DeviceStatusRecord],
    online_ids: &std::collections::HashSet<String>,
    created_device: Option<(&str, &str, &str)>,
    password_notice: Option<(bool, &str)>,
) -> String {
    let esc_endpoint = html_escape(mcp_endpoint);
    let esc_csrf = html_escape(csrf_token);

    let pw_banner = match password_notice {
        Some((true, msg)) => format!(r#"<p class="msg-ok">{}</p>"#, html_escape(msg)),
        Some((false, msg)) => format!(r#"<p class="msg-err">{}</p>"#, html_escape(msg)),
        None => String::new(),
    };

    let created_banner = if let Some((id, name, raw_token)) = created_device {
        format!(
            r#"<div class="card notice">
  <h3>Device Registered: {}</h3>
  <p>Copy this <strong>device_token</strong> now — it will never be shown again:</p>
  <p><code>{}</code></p>
  <p>Device ID: <code>{}</code></p>
</div>"#,
            html_escape(name),
            html_escape(raw_token),
            html_escape(id),
        )
    } else {
        String::new()
    };

    let mut rows = String::new();
    for d in devices {
        let esc_id = html_escape(&d.id);
        let esc_name = html_escape(&d.name);
        let status_pill = if d.revoked_at.is_some() {
            r#"<span class="pill rev">Revoked</span>"#
        } else if online_ids.contains(&d.id) {
            r#"<span class="pill on">Online</span>"#
        } else {
            r#"<span class="pill">Offline</span>"#
        };
        let action = if d.revoked_at.is_none() {
            format!(
                r#"<form method="post" action="/account/devices/{esc_id}/revoke" class="inline-form">
  <input type="hidden" name="csrf_token" value="{esc_csrf}">
  <button type="submit" class="danger">Revoke</button>
</form>"#
            )
        } else {
            format!(
                r#"<form method="post" action="/account/devices/{esc_id}/reactivate" class="inline-form">
  <input type="hidden" name="csrf_token" value="{esc_csrf}">
  <button type="submit" class="secondary">Reactivate</button>
</form>
<form method="post" action="/account/devices/{esc_id}/delete" class="inline-form inline-form-gap">
  <input type="hidden" name="csrf_token" value="{esc_csrf}">
  <button type="submit" class="danger">Remove</button>
</form>"#
            )
        };
        rows.push_str(&format!(
            "<tr><td>{esc_name}</td><td><code>{esc_id}</code></td><td>{status_pill}</td><td>{action}</td></tr>"
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/png" href="/icon.png"><title>Meldkin Account</title>
<link rel="stylesheet" href="/assets/portal.css">
</head>
<body><div class="wrap">
<div class="card row">
  <div class="brand brand-tight">{LOGO_SVG}<div><div class="brand-name">Meldkin Account Portal</div></div></div>
  <form method="post" action="/account/logout"><input type="hidden" name="csrf_token" value="{esc_csrf}"><button type="submit" class="secondary">Sign Out</button></form>
</div>
{created_banner}
<div class="card">
  <h3>Quick Setup (3 Steps)</h3>
  <p>MCP Endpoint: <code>{esc_endpoint}</code></p>
  <ol>
    <li>Download and launch <code>meldkin-desktop</code>, then open <code>http://127.0.0.1:18099</code>.</li>
    <li>Create a device token below and paste it into the Desktop Dashboard Settings tab.</li>
    <li>Add <code>{esc_endpoint}</code> as a custom MCP connector in Gemini, Claude, or ChatGPT Web and sign in.</li>
  </ol>
</div>
<div class="card">
  <h3>Register New Device</h3>
  <form method="post" action="/account/devices" class="form-row">
    <input type="hidden" name="csrf_token" value="{esc_csrf}">
    <input type="text" name="device_name" placeholder="Device Name (e.g. Workstation)" required>
    <input type="text" name="device_id" placeholder="Optional Device ID from Desktop">
    <button type="submit">Create Device Token</button>
  </form>
</div>
<div class="card">
  <h3>Your Devices</h3>
  <table><thead><tr><th>Name</th><th>Device ID</th><th>Status</th><th>Action</th></tr></thead><tbody>{rows}</tbody></table>
</div>
<div class="card">
  <h3>Change Password</h3>
  {pw_banner}
  <form method="post" action="/account/password" class="form-row">
    <input type="hidden" name="csrf_token" value="{esc_csrf}">
    <input type="password" name="current_password" placeholder="Current password" required>
    <input type="password" name="new_password" placeholder="New password (min 8 chars)" minlength="8" required>
    <input type="password" name="confirm_password" placeholder="Confirm new password" minlength="8" required>
    <button type="submit">Update Password</button>
  </form>
</div>
</div></body></html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use std::collections::HashSet;
    use tokio::net::TcpListener;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
    use tokio_tungstenite::tungstenite::http::HeaderName;

    fn extract_hidden_csrf(html: &str) -> String {
        let marker = "name=\"csrf_token\" value=\"";
        let start = html.find(marker).expect("csrf hidden input") + marker.len();
        let end = start + html[start..].find('"').expect("closing quote");
        html[start..end].to_owned()
    }

    fn extract_cookie_pair(headers: &reqwest::header::HeaderMap, name: &str) -> String {
        for val in headers.get_all("set-cookie") {
            let s = val.to_str().expect("str");
            let pair = s.split(';').next().expect("pair");
            if pair.starts_with(&format!("{name}=")) {
                return pair.to_owned();
            }
        }
        panic!("missing cookie {name}");
    }

    #[tokio::test]
    async fn beta_disabled_returns_403_and_self_serve_device_revoke_disconnects_ws() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("beta.db");
        let store = SqliteStore::open(&db_path).expect("open");
        store
            .create_beta_invite("inv-self-1", "test", 2, Some(7))
            .expect("invite");

        // 1. Verify beta_signup_enabled = false returns 403 on GET and POST /beta/register.
        let disabled_cfg = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "http://127.0.0.1".to_owned(),
            jwt_secret: "secret-1".to_owned(),
            db_path: db_path.clone(),
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: false,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: false,
            admin_token: None,
            admin_totp_secret: None,
        });
        let listener_disabled = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr_disabled = listener_disabled.local_addr().expect("addr");
        let app_disabled = build_router(disabled_cfg, store.clone(), RoutingHub::new());
        tokio::spawn(async move {
            let _ = axum::serve(listener_disabled, app_disabled).await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        assert_eq!(
            client
                .get(format!("http://{addr_disabled}/beta/register"))
                .send()
                .await
                .expect("get")
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("http://{addr_disabled}/beta/register"))
                .form(&[
                    ("invite_code", "x"),
                    ("email", "a@b.c"),
                    ("password", "1234567890")
                ])
                .send()
                .await
                .expect("post")
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // 2. Full self-serve beta flow: register -> account -> create device -> WS connect -> revoke.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base_url = format!("http://{addr}");
        let cfg = Arc::new(RelayConfig {
            bind_addr: addr.to_string(),
            public_base_url: base_url.clone(),
            jwt_secret: Uuid::new_v4().to_string(),
            db_path,
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: false,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let hub = RoutingHub::new();
        let app = build_router(cfg, store.clone(), hub.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let get_reg = client
            .get(format!("{base_url}/beta/register"))
            .send()
            .await
            .expect("get reg");
        assert_eq!(get_reg.headers().get("cache-control").unwrap(), "no-store");
        let anon_csrf_cookie = extract_cookie_pair(get_reg.headers(), CSRF_COOKIE_NAME);
        let reg_csrf = extract_hidden_csrf(&get_reg.text().await.expect("html"));

        let post_reg = client
            .post(format!("{base_url}/beta/register"))
            .header("cookie", &anon_csrf_cookie)
            .form(&[
                ("invite_code", "inv-self-1"),
                ("email", "beta@meldkin.dev"),
                ("password", "very-strong-password"),
                ("csrf_token", reg_csrf.as_str()),
            ])
            .send()
            .await
            .expect("post reg");
        assert_eq!(post_reg.status(), reqwest::StatusCode::FOUND);
        let sess_cookie = extract_cookie_pair(post_reg.headers(), SESSION_COOKIE_NAME);

        let get_acct = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .expect("get acct");
        assert_eq!(get_acct.status(), reqwest::StatusCode::OK);
        assert_eq!(get_acct.headers().get("cache-control").unwrap(), "no-store");
        let acct_csrf_cookie = extract_cookie_pair(get_acct.headers(), CSRF_COOKIE_NAME);
        let acct_csrf = extract_hidden_csrf(&get_acct.text().await.expect("acct html"));

        let dev_resp = client
            .post(format!("{base_url}/account/devices"))
            .header("cookie", format!("{sess_cookie}; {acct_csrf_cookie}"))
            .form(&[
                ("device_name", "Beta-PC"),
                ("device_id", "beta-dev-1"),
                ("csrf_token", acct_csrf.as_str()),
            ])
            .send()
            .await
            .expect("create dev");
        assert_eq!(dev_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(dev_resp.headers().get("cache-control").unwrap(), "no-store");
        let revoke_csrf_cookie = extract_cookie_pair(dev_resp.headers(), CSRF_COOKIE_NAME);
        let dev_html = dev_resp.text().await.expect("dev html");
        let tok_marker = "<code>";
        let t_start = dev_html.find(tok_marker).expect("token code tag") + tok_marker.len();
        let t_end = t_start + dev_html[t_start..].find("</code>").expect("end code");
        let raw_dev_token = dev_html[t_start..t_end].to_owned();
        assert_eq!(raw_dev_token.len(), 64);

        let next_csrf_cookie = format!("{sess_cookie}; {revoke_csrf_cookie}");
        let revoke_csrf = extract_hidden_csrf(&dev_html);

        // Connect WebSocket with the new device_token.
        let ws_url = format!("ws://{addr}/ws/client");
        let mut ws_req = ws_url.into_client_request().expect("ws req");
        ws_req.headers_mut().insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Bearer {raw_dev_token}")).expect("auth"),
        );
        ws_req.headers_mut().insert(
            HeaderName::from_static("x-device-id"),
            axum::http::HeaderValue::from_static("beta-dev-1"),
        );
        let (mut ws_stream, _) = connect_async(ws_req).await.expect("ws connect");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let beta_user_id = store
            .authenticate_user("beta@meldkin.dev", "very-strong-password")
            .expect("auth")
            .id;
        assert!(hub.get_connection(&beta_user_id, "beta-dev-1").is_some());

        // Revoke device -> WS closes immediately.
        let revoke_resp = client
            .post(format!("{base_url}/account/devices/beta-dev-1/revoke"))
            .header("cookie", next_csrf_cookie.clone())
            .form(&[("csrf_token", revoke_csrf.as_str())])
            .send()
            .await
            .expect("revoke");
        assert_eq!(revoke_resp.status(), reqwest::StatusCode::FOUND);
        assert!(hub.get_connection(&beta_user_id, "beta-dev-1").is_none());

        use futures_util::StreamExt;
        let next_frame = tokio::time::timeout(std::time::Duration::from_secs(2), ws_stream.next())
            .await
            .expect("ws must close promptly on revoke");
        assert!(next_frame.is_some() || next_frame.is_none());

        // Cross-tenant reactivate must be a no-op.
        assert!(!store
            .reactivate_device("other-user", "beta-dev-1")
            .expect("cross-tenant check"));

        // Fetch /account -> Reactivate button is shown, then reactivate and reconnect WS.
        let acct_after_revoke = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .expect("acct after revoke");
        assert_eq!(acct_after_revoke.status(), reqwest::StatusCode::OK);
        let reactivate_csrf_cookie =
            extract_cookie_pair(acct_after_revoke.headers(), CSRF_COOKIE_NAME);
        let acct_rev_html = acct_after_revoke.text().await.expect("acct rev html");
        assert!(acct_rev_html.contains("/account/devices/beta-dev-1/reactivate"));
        let reactivate_csrf = extract_hidden_csrf(&acct_rev_html);

        let reactivate_resp = client
            .post(format!("{base_url}/account/devices/beta-dev-1/reactivate"))
            .header("cookie", format!("{sess_cookie}; {reactivate_csrf_cookie}"))
            .form(&[("csrf_token", reactivate_csrf.as_str())])
            .send()
            .await
            .expect("reactivate");
        assert_eq!(reactivate_resp.status(), reqwest::StatusCode::FOUND);

        let mut ws_req2 = format!("ws://{addr}/ws/client")
            .into_client_request()
            .expect("ws req2");
        ws_req2.headers_mut().insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Bearer {raw_dev_token}")).expect("auth"),
        );
        ws_req2.headers_mut().insert(
            HeaderName::from_static("x-device-id"),
            axum::http::HeaderValue::from_static("beta-dev-1"),
        );
        let (_ws_stream2, _) = connect_async(ws_req2)
            .await
            .expect("ws reconnect after reactivate");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(hub.get_connection(&beta_user_id, "beta-dev-1").is_some());

        // Active device cannot be deleted before revoking.
        assert!(!store
            .delete_revoked_device(&beta_user_id, "beta-dev-1")
            .expect("delete active guard"));

        // Revoke again, remove it, and re-add the same device_id.
        let acct_active = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .expect("acct active");
        let csrf_c2 = extract_cookie_pair(acct_active.headers(), CSRF_COOKIE_NAME);
        let csrf2 = extract_hidden_csrf(&acct_active.text().await.expect("acct active html"));
        let rev2 = client
            .post(format!("{base_url}/account/devices/beta-dev-1/revoke"))
            .header("cookie", format!("{sess_cookie}; {csrf_c2}"))
            .form(&[("csrf_token", csrf2.as_str())])
            .send()
            .await
            .expect("rev2");
        assert_eq!(rev2.status(), reqwest::StatusCode::FOUND);

        let acct_rev2 = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .expect("acct rev2");
        let csrf_c3 = extract_cookie_pair(acct_rev2.headers(), CSRF_COOKIE_NAME);
        let rev2_html = acct_rev2.text().await.expect("acct rev2 html");
        assert!(rev2_html.contains("/account/devices/beta-dev-1/delete"));
        let csrf3 = extract_hidden_csrf(&rev2_html);

        let del_resp = client
            .post(format!("{base_url}/account/devices/beta-dev-1/delete"))
            .header("cookie", format!("{sess_cookie}; {csrf_c3}"))
            .form(&[("csrf_token", csrf3.as_str())])
            .send()
            .await
            .expect("delete revoked device");
        assert_eq!(del_resp.status(), reqwest::StatusCode::FOUND);

        // Re-add the exact same device_id.
        let acct_after_del = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .expect("acct after del");
        let csrf_c4 = extract_cookie_pair(acct_after_del.headers(), CSRF_COOKIE_NAME);
        let csrf4 = extract_hidden_csrf(&acct_after_del.text().await.expect("acct del html"));
        let readd_resp = client
            .post(format!("{base_url}/account/devices"))
            .header("cookie", format!("{sess_cookie}; {csrf_c4}"))
            .form(&[
                ("device_name", "Beta-PC-Readded"),
                ("device_id", "beta-dev-1"),
                ("csrf_token", csrf4.as_str()),
            ])
            .send()
            .await
            .expect("readd dev");
        assert_eq!(readd_resp.status(), reqwest::StatusCode::OK);
    }

    #[test]
    fn per_ip_auth_rate_limit_blocks_email_rotation() {
        let limiter = RateLimiter::new();
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.10"));

        for i in 0..AUTH_IP_RATE_LIMIT_PER_MIN {
            assert!(check_auth_rate_limits(&limiter, &headers, &format!("u{i}@ex.com")).is_ok());
        }
        // 21st request from the same IP with a fresh email must still be blocked.
        assert!(check_auth_rate_limits(&limiter, &headers, "fresh@ex.com").is_err());
    }

    #[tokio::test]
    async fn one_click_pair_flow_and_callback_validation_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&dir.path().join("pair.db")).expect("open db");
        store
            .create_user("pair@meldkin.dev", "very-strong-password")
            .expect("create user");

        let cfg = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "http://127.0.0.1".to_owned(),
            jwt_secret: generate_hex_token(32),
            db_path: dir.path().join("pair.db"),
            allowed_redirect_hosts: std::collections::HashSet::from(["claude.ai".to_owned()]),
            allow_localhost_redirect: true,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let hub = RoutingHub::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let router = crate::build_router(cfg, store.clone(), hub);
        tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve");
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let base_url = format!("http://{addr}");

        // Legacy v0.1.5 client without pair_v=2 is rejected with 426 Upgrade Required.
        let legacy_pair = client
            .get(format!("{base_url}/account/pair"))
            .query(&[
                ("device_id", "pair-dev-1"),
                ("device_name", "Workstation"),
                ("callback", "http://127.0.0.1:18099/pair/callback"),
                ("state", "0123456789abcdef0123456789abcdef"),
            ])
            .send()
            .await
            .expect("legacy pair");
        assert_eq!(legacy_pair.status(), reqwest::StatusCode::UPGRADE_REQUIRED);

        // Reject non-loopback callback.
        let bad_cb = client
            .get(format!("{base_url}/account/pair"))
            .query(&[
                ("device_id", "pair-dev-1"),
                ("device_name", "Workstation"),
                ("callback", "https://evil.example/pair/callback"),
                ("pair_v", "2"),
                ("state", "0123456789abcdef0123456789abcdef"),
            ])
            .send()
            .await
            .expect("bad cb");
        assert_eq!(bad_cb.status(), reqwest::StatusCode::BAD_REQUEST);

        // Unauthenticated GET /account/pair redirects to /account/login?next=...
        let unauth_pair = client
            .get(format!("{base_url}/account/pair"))
            .query(&[
                ("device_id", "pair-dev-1"),
                ("device_name", "Workstation"),
                ("callback", "http://127.0.0.1:18099/pair/callback"),
                ("pair_v", "2"),
                ("state", "0123456789abcdef0123456789abcdef"),
            ])
            .send()
            .await
            .expect("unauth pair");
        assert_eq!(unauth_pair.status(), reqwest::StatusCode::FOUND);
        let login_loc = unauth_pair
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(login_loc.starts_with("/account/login?next="));

        // Login preserves `next` redirect back to /account/pair.
        let login_page = client
            .get(format!("{base_url}{login_loc}"))
            .send()
            .await
            .expect("login page");
        let login_csrf_cookie = extract_cookie_pair(login_page.headers(), CSRF_COOKIE_NAME);
        let login_html = login_page.text().await.expect("login html");
        let login_csrf = extract_hidden_csrf(&login_html);
        let next_marker = "name=\"next\" value=\"";
        let n_start = login_html.find(next_marker).expect("next input") + next_marker.len();
        let n_end = n_start + login_html[n_start..].find('"').expect("next end");
        let next_val = login_html[n_start..n_end].replace("&amp;", "&");

        let login_post = client
            .post(format!("{base_url}/account/login"))
            .header("cookie", &login_csrf_cookie)
            .form(&[
                ("email", "pair@meldkin.dev"),
                ("password", "very-strong-password"),
                ("csrf_token", login_csrf.as_str()),
                ("next", next_val.as_str()),
            ])
            .send()
            .await
            .expect("login post");
        assert_eq!(login_post.status(), reqwest::StatusCode::FOUND);
        let sess_cookie = extract_cookie_pair(login_post.headers(), SESSION_COOKIE_NAME);
        let pair_loc = login_post
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(pair_loc.starts_with("/account/pair?"));

        // Confirm page renders and POST /account/pair returns auto-submitting form with device_token.
        let pair_page = client
            .get(format!("{base_url}{pair_loc}"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .expect("pair page");
        assert_eq!(pair_page.status(), reqwest::StatusCode::OK);
        let pair_csrf_cookie = extract_cookie_pair(pair_page.headers(), CSRF_COOKIE_NAME);
        let pair_csrf = extract_hidden_csrf(&pair_page.text().await.expect("pair html"));

        let post_pair = client
            .post(format!("{base_url}/account/pair"))
            .header("cookie", format!("{sess_cookie}; {pair_csrf_cookie}"))
            .form(&[
                ("device_id", "pair-dev-1"),
                ("device_name", "Workstation"),
                ("callback", "http://127.0.0.1:18099/pair/callback"),
                ("pair_v", "2"),
                ("state", "0123456789abcdef0123456789abcdef"),
                ("csrf_token", pair_csrf.as_str()),
            ])
            .send()
            .await
            .expect("post pair");
        assert_eq!(post_pair.status(), reqwest::StatusCode::OK);
        let post_html = post_pair.text().await.expect("post pair html");
        assert!(post_html.contains("http://127.0.0.1:18099/pair/callback"));
        assert!(post_html.contains("name=\"device_token\""));

        // Re-pairing the same device_id rotates token cleanly without error.
        let post_pair2 = client
            .post(format!("{base_url}/account/pair"))
            .header("cookie", format!("{sess_cookie}; {pair_csrf_cookie}"))
            .form(&[
                ("device_id", "pair-dev-1"),
                ("device_name", "Workstation-Renamed"),
                ("callback", "http://127.0.0.1:18099/pair/callback"),
                ("pair_v", "2"),
                ("state", "0123456789abcdef0123456789abcdef"),
                ("csrf_token", pair_csrf.as_str()),
            ])
            .send()
            .await
            .expect("post pair 2");
        assert_eq!(post_pair2.status(), reqwest::StatusCode::OK);

        // New user with invite code: /account/login?next=... -> /beta/register?next=... -> /account/pair -> POST /account/pair.
        store
            .create_beta_invite("mk_inv_pair_test_123", "pair-test", 1, None)
            .expect("create invite");
        assert!(login_html.contains("/beta/register?next="));
        let reg_marker = "href=\"/beta/register?next=";
        let r_start = login_html.find(reg_marker).expect("reg link") + "href=\"".len();
        let r_end = r_start + login_html[r_start..].find('"').expect("reg link end");
        let reg_path = login_html[r_start..r_end].replace("&amp;", "&");

        let reg_page = client
            .get(format!("{base_url}{reg_path}"))
            .send()
            .await
            .expect("reg page");
        assert_eq!(reg_page.status(), reqwest::StatusCode::OK);
        let reg_csrf_cookie = extract_cookie_pair(reg_page.headers(), CSRF_COOKIE_NAME);
        let reg_html = reg_page.text().await.expect("reg html");
        let reg_csrf = extract_hidden_csrf(&reg_html);
        let rn_start = reg_html.find(next_marker).expect("reg next") + next_marker.len();
        let rn_end = rn_start + reg_html[rn_start..].find('"').expect("reg next end");
        let reg_next = reg_html[rn_start..rn_end].replace("&amp;", "&");

        let reg_post = client
            .post(format!("{base_url}/beta/register"))
            .header("cookie", &reg_csrf_cookie)
            .form(&[
                ("invite_code", "mk_inv_pair_test_123"),
                ("email", "newbeta@meldkin.dev"),
                ("password", "very-strong-password"),
                ("csrf_token", reg_csrf.as_str()),
                ("next", reg_next.as_str()),
            ])
            .send()
            .await
            .expect("reg post");
        assert_eq!(reg_post.status(), reqwest::StatusCode::FOUND);
        let new_sess_cookie = extract_cookie_pair(reg_post.headers(), SESSION_COOKIE_NAME);
        let new_pair_loc = reg_post
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(new_pair_loc.starts_with("/account/pair?"));

        let new_pair_page = client
            .get(format!("{base_url}{new_pair_loc}"))
            .header("cookie", &new_sess_cookie)
            .send()
            .await
            .expect("new pair page");
        assert_eq!(new_pair_page.status(), reqwest::StatusCode::OK);
        let new_pair_csrf_cookie = extract_cookie_pair(new_pair_page.headers(), CSRF_COOKIE_NAME);
        let new_pair_csrf =
            extract_hidden_csrf(&new_pair_page.text().await.expect("new pair html"));

        let new_post_pair = client
            .post(format!("{base_url}/account/pair"))
            .header(
                "cookie",
                format!("{new_sess_cookie}; {new_pair_csrf_cookie}"),
            )
            .form(&[
                ("device_id", "pair-dev-new-user"),
                ("device_name", "New-Laptop"),
                ("callback", "http://127.0.0.1:18099/pair/callback"),
                ("pair_v", "2"),
                ("state", "0123456789abcdef0123456789abcdef"),
                ("csrf_token", new_pair_csrf.as_str()),
            ])
            .send()
            .await
            .expect("new post pair");
        assert_eq!(new_post_pair.status(), reqwest::StatusCode::OK);
        let new_post_html = new_post_pair.text().await.expect("new post pair html");
        assert!(new_post_html.contains("name=\"device_token\""));
        assert!(new_post_html.contains("name=\"pair_id\""));
    }

    fn extract_hidden_input(html: &str, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = html.find(&marker).expect("hidden input") + marker.len();
        let end = start + html[start..].find('"').expect("end quote");
        html[start..end].to_owned()
    }

    #[tokio::test]
    async fn two_phase_pairing_preserves_old_token_until_confirmed_and_handles_edge_cases() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&dir.path().join("pair2.db")).expect("open db");
        let user1 = store
            .create_user("owner1@meldkin.dev", "very-strong-password")
            .expect("user1");
        let user2 = store
            .create_user("owner2@meldkin.dev", "very-strong-password")
            .expect("user2");
        store
            .register_device("dev-re-1", &user1.id, "Primary", "old-active-token")
            .expect("dev1");

        let cfg = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "http://127.0.0.1".to_owned(),
            jwt_secret: generate_hex_token(32),
            db_path: dir.path().join("pair2.db"),
            allowed_redirect_hosts: std::collections::HashSet::new(),
            allow_localhost_redirect: true,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let hub = RoutingHub::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let router = crate::build_router(cfg, store.clone(), hub);
        tokio::spawn(async move {
            axum::serve(listener, router).await.expect("serve");
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let base_url = format!("http://{addr}");

        // Login as user1.
        let login_page = client
            .get(format!("{base_url}/account/login"))
            .send()
            .await
            .expect("login page");
        let login_csrf_cookie = extract_cookie_pair(login_page.headers(), CSRF_COOKIE_NAME);
        let login_csrf = extract_hidden_csrf(&login_page.text().await.unwrap());
        let login_res = client
            .post(format!("{base_url}/account/login"))
            .header("cookie", &login_csrf_cookie)
            .form(&[
                ("email", "owner1@meldkin.dev"),
                ("password", "very-strong-password"),
                ("csrf_token", login_csrf.as_str()),
            ])
            .send()
            .await
            .expect("login");
        let sess1 = extract_cookie_pair(login_res.headers(), SESSION_COOKIE_NAME);

        // Open pair page and approve pairing.
        let pair_page = client
            .get(format!(
                "{base_url}/account/pair?device_id=dev-re-1&device_name=Primary-V2&callback=http://127.0.0.1:18099/pair/callback&pair_v=2&state=0123456789abcdef0123456789abcdef"
            ))
            .header("cookie", &sess1)
            .send()
            .await
            .expect("pair page");
        let pair_csrf_cookie = extract_cookie_pair(pair_page.headers(), CSRF_COOKIE_NAME);
        let pair_csrf = extract_hidden_csrf(&pair_page.text().await.unwrap());

        // Legacy POST /account/pair without pair_v=2 returns 426 and keeps old token active.
        let legacy_post = client
            .post(format!("{base_url}/account/pair"))
            .header("cookie", format!("{sess1}; {pair_csrf_cookie}"))
            .form(&[
                ("device_id", "dev-re-1"),
                ("device_name", "Primary-V2"),
                ("callback", "http://127.0.0.1:18099/pair/callback"),
                ("state", "0123456789abcdef0123456789abcdef"),
                ("csrf_token", pair_csrf.as_str()),
            ])
            .send()
            .await
            .expect("legacy post");
        assert_eq!(legacy_post.status(), reqwest::StatusCode::UPGRADE_REQUIRED);
        assert!(store
            .verify_device_token("dev-re-1", "old-active-token")
            .is_ok());

        let post_pair = client
            .post(format!("{base_url}/account/pair"))
            .header("cookie", format!("{sess1}; {pair_csrf_cookie}"))
            .form(&[
                ("device_id", "dev-re-1"),
                ("device_name", "Primary-V2"),
                ("callback", "http://127.0.0.1:18099/pair/callback"),
                ("pair_v", "2"),
                ("state", "0123456789abcdef0123456789abcdef"),
                ("csrf_token", pair_csrf.as_str()),
            ])
            .send()
            .await
            .expect("post pair");
        assert_eq!(post_pair.status(), reqwest::StatusCode::OK);
        let post_html = post_pair.text().await.unwrap();
        let new_token = extract_hidden_input(&post_html, "device_token");
        let pair_id = extract_hidden_input(&post_html, "pair_id");

        // Before confirm (e.g., callback lost or config write failed): old token STILL works!
        assert!(store
            .verify_device_token("dev-re-1", "old-active-token")
            .is_ok());
        assert!(store.verify_device_token("dev-re-1", &new_token).is_err());

        // Wrong credential on confirm -> 401 and old token remains valid.
        let bad_confirm = client
            .post(format!("{base_url}/account/pair/confirm"))
            .json(&serde_json::json!({
                "pair_id": pair_id,
                "device_id": "dev-re-1",
                "device_token": "wrong-token",
            }))
            .send()
            .await
            .expect("bad confirm");
        assert_eq!(bad_confirm.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert!(store
            .verify_device_token("dev-re-1", "old-active-token")
            .is_ok());

        // Valid confirm -> 200, new token becomes active, old token is rejected.
        let ok_confirm = client
            .post(format!("{base_url}/account/pair/confirm"))
            .json(&serde_json::json!({
                "pair_id": pair_id,
                "device_id": "dev-re-1",
                "device_token": new_token,
            }))
            .send()
            .await
            .expect("ok confirm");
        assert_eq!(ok_confirm.status(), reqwest::StatusCode::OK);
        assert!(store.verify_device_token("dev-re-1", &new_token).is_ok());
        assert!(store
            .verify_device_token("dev-re-1", "old-active-token")
            .is_err());

        // Idempotent retry while token is still active -> 200 already_confirmed.
        let retry_confirm = client
            .post(format!("{base_url}/account/pair/confirm"))
            .json(&serde_json::json!({
                "pair_id": pair_id,
                "device_id": "dev-re-1",
                "device_token": new_token,
            }))
            .send()
            .await
            .expect("retry confirm");
        assert_eq!(retry_confirm.status(), reqwest::StatusCode::OK);
        let retry_json: serde_json::Value = retry_confirm.json().await.unwrap();
        assert_eq!(retry_json["status"], "already_confirmed");

        // Start & confirm a newer pairing (pair_id_2, token_2) -> old pair_id must return 409 Conflict, NOT 200 already_confirmed.
        let pair_id_2 = store
            .begin_device_pairing("dev-re-1", &user1.id, "Primary-V2b", "newer-token-2", 300)
            .expect("begin 2");
        let ok_confirm_2 = client
            .post(format!("{base_url}/account/pair/confirm"))
            .json(&serde_json::json!({
                "pair_id": pair_id_2,
                "device_id": "dev-re-1",
                "device_token": "newer-token-2",
            }))
            .send()
            .await
            .expect("confirm 2");
        assert_eq!(ok_confirm_2.status(), reqwest::StatusCode::OK);

        let stale_retry = client
            .post(format!("{base_url}/account/pair/confirm"))
            .json(&serde_json::json!({
                "pair_id": pair_id,
                "device_id": "dev-re-1",
                "device_token": new_token,
            }))
            .send()
            .await
            .expect("stale retry");
        assert_eq!(stale_retry.status(), reqwest::StatusCode::CONFLICT);
        assert!(store
            .verify_device_token("dev-re-1", "newer-token-2")
            .is_ok());

        // Expired pending pairing -> 410 Gone and existing token stays valid.
        let exp_pair_id = store
            .begin_device_pairing("dev-re-1", &user1.id, "Primary-V3", "exp-tok", -10)
            .expect("begin expired");
        let exp_confirm = client
            .post(format!("{base_url}/account/pair/confirm"))
            .json(&serde_json::json!({
                "pair_id": exp_pair_id,
                "device_id": "dev-re-1",
                "device_token": "exp-tok",
            }))
            .send()
            .await
            .expect("exp confirm");
        assert_eq!(exp_confirm.status(), reqwest::StatusCode::GONE);
        assert!(store
            .verify_device_token("dev-re-1", "newer-token-2")
            .is_ok());

        // Device belonging to another user -> 409 Conflict.
        assert!(matches!(
            store.begin_device_pairing("dev-re-1", &user2.id, "Hijack", "tok-u2", 300),
            Err(crate::store::sqlite::StoreError::InvalidCredential)
        ));

        // Revoking a device cancels pending pairings, prevents accidental re-activation,
        // and causes retry of previously confirmed pair_id_2 to return 403 Forbidden.
        let pending_before_revoke = store
            .begin_device_pairing("dev-re-1", &user1.id, "Primary-V4", "rev-tok", 300)
            .expect("begin before revoke");
        assert!(store.revoke_device(&user1.id, "dev-re-1").expect("revoke"));
        let confirm_after_revoke = client
            .post(format!("{base_url}/account/pair/confirm"))
            .json(&serde_json::json!({
                "pair_id": pending_before_revoke,
                "device_id": "dev-re-1",
                "device_token": "rev-tok",
            }))
            .send()
            .await
            .expect("confirm after revoke");
        assert_eq!(
            confirm_after_revoke.status(),
            reqwest::StatusCode::NOT_FOUND
        );

        let retry_confirmed_after_revoke = client
            .post(format!("{base_url}/account/pair/confirm"))
            .json(&serde_json::json!({
                "pair_id": pair_id_2,
                "device_id": "dev-re-1",
                "device_token": "newer-token-2",
            }))
            .send()
            .await
            .expect("retry after revoke");
        assert_eq!(
            retry_confirmed_after_revoke.status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert!(store.verify_device_token("dev-re-1", "rev-tok").is_err());
        assert!(store
            .verify_device_token("dev-re-1", "newer-token-2")
            .is_err());
    }

    #[tokio::test]
    async fn account_change_password_verifies_current_password_and_updates_hash() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("acct-pw.db")).expect("open");
        let _user = store
            .create_user("selfpw@meldkin.dev", "old-pass-1234")
            .expect("user");
        let config = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "https://mcp.meldkin.com".to_owned(),
            jwt_secret: "acct-pw-secret".to_owned(),
            db_path: tmp.path().join("acct-pw.db"),
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: false,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base_url = format!("http://{addr}");
        let app = build_router(config, store.clone(), RoutingHub::new());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        let login_page = client
            .get(format!("{base_url}/account/login"))
            .send()
            .await
            .unwrap();
        let login_csrf_cookie = extract_cookie_pair(login_page.headers(), CSRF_COOKIE_NAME);
        let login_html = login_page.text().await.unwrap();
        let login_csrf = extract_hidden_csrf(&login_html);

        let login_resp = client
            .post(format!("{base_url}/account/login"))
            .header("cookie", &login_csrf_cookie)
            .form(&[
                ("email", "selfpw@meldkin.dev"),
                ("password", "old-pass-1234"),
                ("csrf_token", login_csrf.as_str()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), reqwest::StatusCode::FOUND);
        let sess_cookie = extract_cookie_pair(login_resp.headers(), SESSION_COOKIE_NAME);

        let acct_page = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .unwrap();
        let acct_csrf_cookie = extract_cookie_pair(acct_page.headers(), CSRF_COOKIE_NAME);
        let acct_html = acct_page.text().await.unwrap();
        let acct_csrf = extract_hidden_csrf(&acct_html);

        // Wrong current password must not change password.
        let bad_resp = client
            .post(format!("{base_url}/account/password"))
            .header("cookie", format!("{sess_cookie}; {acct_csrf_cookie}"))
            .form(&[
                ("csrf_token", acct_csrf.as_str()),
                ("current_password", "wrong-pass"),
                ("new_password", "new-pass-5678"),
                ("confirm_password", "new-pass-5678"),
            ])
            .send()
            .await
            .unwrap();
        assert!(bad_resp
            .text()
            .await
            .unwrap()
            .contains("Current password is incorrect."));
        assert!(store
            .authenticate_user("selfpw@meldkin.dev", "old-pass-1234")
            .is_ok());

        // Re-fetch CSRF cookie for valid update.
        let acct2 = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .unwrap();
        let csrf_cookie2 = extract_cookie_pair(acct2.headers(), CSRF_COOKIE_NAME);
        let csrf2 = extract_hidden_csrf(&acct2.text().await.unwrap());

        let ok_resp = client
            .post(format!("{base_url}/account/password"))
            .header("cookie", format!("{sess_cookie}; {csrf_cookie2}"))
            .form(&[
                ("csrf_token", csrf2.as_str()),
                ("current_password", "old-pass-1234"),
                ("new_password", "new-pass-5678"),
                ("confirm_password", "new-pass-5678"),
            ])
            .send()
            .await
            .unwrap();
        assert!(ok_resp
            .text()
            .await
            .unwrap()
            .contains("Password updated successfully."));
        assert!(store
            .authenticate_user("selfpw@meldkin.dev", "old-pass-1234")
            .is_err());
        assert!(store
            .authenticate_user("selfpw@meldkin.dev", "new-pass-5678")
            .is_ok());

        // Stale session cookie must be rejected by GET /account after password change.
        let stale_acct = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(stale_acct.status(), reqwest::StatusCode::FOUND);
        assert_eq!(
            stale_acct
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok()),
            Some("/account/login")
        );
    }

    #[tokio::test]
    async fn password_change_invalidates_existing_session_cookie() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("acct-pw-inv.db")).expect("open");
        let _user = store
            .create_user("sessinv@meldkin.dev", "old-pass-1234")
            .expect("user");
        let config = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "https://mcp.meldkin.com".to_owned(),
            jwt_secret: "acct-pw-inv-secret".to_owned(),
            db_path: tmp.path().join("acct-pw-inv.db"),
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: false,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: None,
            admin_totp_secret: None,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base_url = format!("http://{addr}");
        let app = build_router(config, store, RoutingHub::new());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        let login_page = client
            .get(format!("{base_url}/account/login"))
            .send()
            .await
            .unwrap();
        let login_csrf_cookie = extract_cookie_pair(login_page.headers(), CSRF_COOKIE_NAME);
        let login_csrf = extract_hidden_csrf(&login_page.text().await.unwrap());

        let login_resp = client
            .post(format!("{base_url}/account/login"))
            .header("cookie", &login_csrf_cookie)
            .form(&[
                ("email", "sessinv@meldkin.dev"),
                ("password", "old-pass-1234"),
                ("csrf_token", login_csrf.as_str()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), reqwest::StatusCode::FOUND);
        let sess_cookie = extract_cookie_pair(login_resp.headers(), SESSION_COOKIE_NAME);

        // Failed password change must keep the existing session cookie valid.
        let acct1 = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(acct1.status(), reqwest::StatusCode::OK);
        let csrf_cookie1 = extract_cookie_pair(acct1.headers(), CSRF_COOKIE_NAME);
        let csrf1 = extract_hidden_csrf(&acct1.text().await.unwrap());

        let bad_pw = client
            .post(format!("{base_url}/account/password"))
            .header("cookie", format!("{sess_cookie}; {csrf_cookie1}"))
            .form(&[
                ("csrf_token", csrf1.as_str()),
                ("current_password", "wrong-pass"),
                ("new_password", "new-pass-5678"),
                ("confirm_password", "new-pass-5678"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_pw.status(), reqwest::StatusCode::OK);

        // Session cookie is still accepted by GET /account after failed change.
        let acct2 = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(acct2.status(), reqwest::StatusCode::OK);
        let csrf_cookie2 = extract_cookie_pair(acct2.headers(), CSRF_COOKIE_NAME);
        let csrf2 = extract_hidden_csrf(&acct2.text().await.unwrap());

        // Successful password change invalidates the old session cookie and issues a fresh one.
        let ok_pw = client
            .post(format!("{base_url}/account/password"))
            .header("cookie", format!("{sess_cookie}; {csrf_cookie2}"))
            .form(&[
                ("csrf_token", csrf2.as_str()),
                ("current_password", "old-pass-1234"),
                ("new_password", "new-pass-5678"),
                ("confirm_password", "new-pass-5678"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(ok_pw.status(), reqwest::StatusCode::OK);
        let new_sess_cookie = extract_cookie_pair(ok_pw.headers(), SESSION_COOKIE_NAME);
        assert_ne!(new_sess_cookie, sess_cookie);
        assert!(ok_pw
            .text()
            .await
            .unwrap()
            .contains("Password updated successfully."));

        let after_pw = client
            .get(format!("{base_url}/account"))
            .header("cookie", &sess_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(after_pw.status(), reqwest::StatusCode::FOUND);
        assert_eq!(
            after_pw
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok()),
            Some("/account/login")
        );

        let after_pw_new = client
            .get(format!("{base_url}/account"))
            .header("cookie", &new_sess_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(after_pw_new.status(), reqwest::StatusCode::OK);
    }
}
