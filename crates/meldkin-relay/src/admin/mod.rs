//! Private owner-only Admin Stats & Invite Management portal (`/admin/*`).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, RETRY_AFTER,
    SET_COOKIE, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use ring::hmac::{sign, Key, HMAC_SHA1_FOR_LEGACY_USE_ONLY};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::RelayConfig;
use crate::hub::rate_limit::{extract_client_ip, RateLimiter};
use crate::hub::state::RoutingHub;
use crate::store::sqlite::{now_unix_secs, AdminStats, AuditEventRecord, SqliteStore};

const ADMIN_COOKIE_NAME: &str = "meldkin_admin_session";
const ADMIN_CSRF_COOKIE_NAME: &str = "meldkin_admin_csrf";
const SESSION_TTL_SECS: i64 = 12 * 60 * 60;
const CSRF_TTL_SECS: i64 = 60 * 60;
const ADMIN_LOGIN_LIMIT_PER_MIN: u32 = 10;

/// Shared state for `/admin/*` handlers.
#[derive(Clone)]
pub struct AdminState {
    pub config: Arc<RelayConfig>,
    pub store: SqliteStore,
    pub hub: RoutingHub,
    pub auth_limiter: RateLimiter,
}

#[derive(Debug, Deserialize)]
pub struct AdminLoginForm {
    pub admin_token: String,
    #[serde(default)]
    pub totp_code: String,
    #[serde(default)]
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminCsrfForm {
    #[serde(default)]
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateInviteForm {
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_max_uses")]
    pub max_uses: i64,
    #[serde(default = "default_ttl_days")]
    pub ttl_days: i64,
    #[serde(default)]
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct FeedbackStatusForm {
    pub status: String,
    #[serde(default)]
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct UserPlanForm {
    pub plan: String,
    #[serde(default)]
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordForm {
    #[serde(default)]
    pub csrf_token: String,
}

fn generate_temp_password() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    format!(
        "Mk-{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn default_max_uses() -> i64 {
    5
}

fn default_ttl_days() -> i64 {
    14
}

fn admin_enabled(config: &RelayConfig) -> Option<&str> {
    config
        .admin_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn totp_code(secret: &[u8], step: i64) -> String {
    let counter = (step as u64).to_be_bytes();
    let tag = sign(&Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret), &counter);
    let mac = tag.as_ref();
    let offset = (mac[19] & 0x0f) as usize;
    let binary = ((mac[offset] & 0x7f) as u32) << 24
        | (mac[offset + 1] as u32) << 16
        | (mac[offset + 2] as u32) << 8
        | (mac[offset + 3] as u32);
    let code = binary % 1_000_000;
    format!("{code:06}")
}

fn verify_totp_code(secret: &[u8], code: &str, now: i64) -> Option<i64> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = now.div_euclid(30);
    for candidate in [step - 1, step, step + 1] {
        let expected = totp_code(secret, candidate);
        if bool::from(expected.as_bytes().ct_eq(trimmed.as_bytes())) {
            return Some(candidate);
        }
    }
    None
}

/// `GET /admin/login`
pub async fn get_admin_login(State(state): State<AdminState>) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, "admin-anon");
    html_response(
        StatusCode::OK,
        render_admin_login_html(&csrf_token, None, state.config.admin_totp_secret.is_some()),
        Some(csrf_cookie),
    )
}

/// `POST /admin/login`
pub async fn post_admin_login(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Form(form): Form<AdminLoginForm>,
) -> Response {
    let Some(expected_token) = admin_enabled(&state.config) else {
        return not_found_no_store();
    };
    let totp_required = state.config.admin_totp_secret.is_some();

    let ip = extract_client_ip(&headers);
    if let Err(retry_after) = state
        .auth_limiter
        .check_and_record(&format!("admin_ip:{ip}"), ADMIN_LOGIN_LIMIT_PER_MIN)
    {
        return rate_limited_no_store(retry_after);
    }

    let key = format!("admin:{ip}");
    let now = now_unix_secs();
    let remaining = state.store.login_lock_remaining(&key, now).unwrap_or(0);
    if remaining > 0 {
        return rate_limited_no_store(remaining as u64);
    }

    if !verify_csrf_cookie(&state.config, &headers, "admin-anon", &form.csrf_token) {
        let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, "admin-anon");
        return html_response(
            StatusCode::FORBIDDEN,
            render_admin_login_html(
                &csrf_token,
                Some("Invalid or expired form session"),
                totp_required,
            ),
            Some(csrf_cookie),
        );
    }

    let submitted_hash = Sha256::digest(form.admin_token.trim().as_bytes());
    let expected_hash = Sha256::digest(expected_token.as_bytes());
    if !bool::from(submitted_hash.ct_eq(&expected_hash)) {
        let _ = state.store.record_login_failure(&key, now);
        let _ = state
            .store
            .append_audit_event("admin", "admin.login_failed", "admin");
        let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, "admin-anon");
        return html_response(
            StatusCode::UNAUTHORIZED,
            render_admin_login_html(&csrf_token, Some("Invalid admin token"), totp_required),
            Some(csrf_cookie),
        );
    }

    if let Some(secret) = state.config.admin_totp_secret.as_deref() {
        let Some(step) = verify_totp_code(secret, &form.totp_code, now) else {
            let _ = state.store.record_login_failure(&key, now);
            let _ = state
                .store
                .append_audit_event("admin", "admin.login_failed", "admin");
            let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, "admin-anon");
            return html_response(
                StatusCode::UNAUTHORIZED,
                render_admin_login_html(&csrf_token, Some("Invalid TOTP code"), true),
                Some(csrf_cookie),
            );
        };
        match state.store.consume_totp_step(step) {
            Ok(true) => {}
            Ok(false) => {
                let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, "admin-anon");
                return html_response(
                    StatusCode::UNAUTHORIZED,
                    render_admin_login_html(&csrf_token, Some("TOTP code already used"), true),
                    Some(csrf_cookie),
                );
            }
            Err(_) => {
                return plain_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to verify TOTP state",
                );
            }
        }
    }

    let _ = state.store.clear_login_failures(&key);
    let _ = state
        .store
        .append_audit_event("admin", "admin.login", "admin");
    let session_cookie = issue_admin_session_cookie(&state.config);
    redirect_with_cookie("/admin", session_cookie)
}

/// `POST /admin/logout`
pub async fn post_admin_logout(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Form(form): Form<AdminCsrfForm>,
) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    if !verify_admin_session(&state.config, &headers) {
        return redirect_no_store("/admin/login");
    }
    if !verify_csrf_cookie(&state.config, &headers, "admin", &form.csrf_token) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid CSRF token");
    }
    let clear = format!(
        "{ADMIN_COOKIE_NAME}=; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=0{}",
        secure_attr(&state.config)
    );
    redirect_with_cookie("/admin/login", clear)
}

/// `GET /admin`
pub async fn get_admin_dashboard(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    if !verify_admin_session(&state.config, &headers) {
        return redirect_no_store("/admin/login");
    }
    render_admin_page(&state, StatusCode::OK, None, None).await
}

/// `GET /admin/audit`
pub async fn get_admin_audit(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    if !verify_admin_session(&state.config, &headers) {
        return redirect_no_store("/admin/login");
    }
    let Ok((count, valid)) = state.store.verify_audit_chain() else {
        return plain_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to load audit log",
        );
    };
    let Ok(events) = state.store.recent_audit_events(100) else {
        return plain_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to load audit log",
        );
    };
    html_response(
        StatusCode::OK,
        render_admin_audit_html((count, valid), &events),
        None,
    )
}

/// `POST /admin/invites`
pub async fn post_admin_create_invite(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Form(form): Form<CreateInviteForm>,
) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    if !verify_admin_session(&state.config, &headers) {
        return redirect_no_store("/admin/login");
    }
    if !verify_csrf_cookie(&state.config, &headers, "admin", &form.csrf_token) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let max_uses = form.max_uses.clamp(1, 1000);
    let ttl_days = if form.ttl_days > 0 {
        Some(form.ttl_days.min(365))
    } else {
        None
    };
    let label = form.label.trim().chars().take(64).collect::<String>();

    let mut raw_bytes = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw_bytes);
    let mut raw_code = String::with_capacity(40);
    raw_code.push_str("mk_inv_");
    for b in raw_bytes {
        use std::fmt::Write as _;
        let _ = write!(raw_code, "{b:02x}");
    }

    if let Err(err) = state
        .store
        .create_beta_invite(&raw_code, &label, max_uses, ttl_days)
    {
        return render_admin_page(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            Some(&format!("Failed to create invite: {err}")),
        )
        .await;
    }

    render_admin_page(
        &state,
        StatusCode::OK,
        Some((&raw_code, &label, max_uses)),
        None,
    )
    .await
}

/// `POST /admin/feedback/{id}/status`
pub async fn post_admin_feedback_status(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<FeedbackStatusForm>,
) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    if !verify_admin_session(&state.config, &headers) {
        return redirect_no_store("/admin/login");
    }
    if !verify_csrf_cookie(&state.config, &headers, "admin", &form.csrf_token) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid CSRF token");
    }
    let next_status = form.status.trim();
    if !matches!(next_status, "new" | "reviewed" | "resolved") {
        return render_admin_page(
            &state,
            StatusCode::BAD_REQUEST,
            None,
            Some("Invalid feedback status."),
        )
        .await;
    }
    if let Err(err) = state.store.update_feedback_status(&id, next_status) {
        return render_admin_page(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            Some(&format!("Failed to update feedback status: {err}")),
        )
        .await;
    }
    redirect_no_store("/admin")
}

/// `POST /admin/feedback/{id}/delete`
pub async fn post_admin_delete_feedback(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AdminCsrfForm>,
) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    if !verify_admin_session(&state.config, &headers) {
        return redirect_no_store("/admin/login");
    }
    if !verify_csrf_cookie(&state.config, &headers, "admin", &form.csrf_token) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid CSRF token");
    }
    if let Err(err) = state.store.delete_feedback(&id) {
        return render_admin_page(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            Some(&format!("Failed to delete feedback: {err}")),
        )
        .await;
    }
    let _ = state
        .store
        .append_audit_event("admin", "admin.feedback_delete", &id);
    redirect_no_store("/admin")
}

/// `POST /admin/users/{user_id}/plan`
pub async fn post_admin_set_user_plan(
    State(state): State<AdminState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<UserPlanForm>,
) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    if !verify_admin_session(&state.config, &headers) {
        return redirect_no_store("/admin/login");
    }
    if !verify_csrf_cookie(&state.config, &headers, "admin", &form.csrf_token) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid CSRF token");
    }
    let next_plan = form.plan.trim();
    if next_plan != "free" && next_plan != "unlimited" {
        return render_admin_page(&state, StatusCode::BAD_REQUEST, None, Some("Invalid plan."))
            .await;
    }
    let enforce_cap = if next_plan == "free" {
        Some(state.config.max_active_devices_per_user)
    } else {
        None
    };
    match state
        .hub
        .update_user_plan_and_enforce(&user_id, enforce_cap, || {
            state.store.set_user_plan(&user_id, next_plan)
        }) {
        Ok(true) => {
            let _ = state
                .store
                .append_audit_event("admin", "admin.user_plan", &user_id);
            redirect_no_store("/admin")
        }
        Ok(false) => {
            render_admin_page(
                &state,
                StatusCode::NOT_FOUND,
                None,
                Some("User account not found."),
            )
            .await
        }
        Err(err) => {
            render_admin_page(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                Some(&format!("Failed to update user plan: {err}")),
            )
            .await
        }
    }
}

/// `POST /admin/users/{user_id}/reset-password`
pub async fn post_admin_reset_user_password(
    State(state): State<AdminState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<ResetPasswordForm>,
) -> Response {
    if admin_enabled(&state.config).is_none() {
        return not_found_no_store();
    }
    if !verify_admin_session(&state.config, &headers) {
        return redirect_no_store("/admin/login");
    }
    if !verify_csrf_cookie(&state.config, &headers, "admin", &form.csrf_token) {
        return plain_no_store(StatusCode::FORBIDDEN, "invalid CSRF token");
    }

    let temp_pw = generate_temp_password();
    let store_clone = state.store.clone();
    let uid_clone = user_id.clone();
    let pw_clone = temp_pw.clone();
    let res =
        tokio::task::spawn_blocking(move || store_clone.set_user_password(&uid_clone, &pw_clone))
            .await;

    match res {
        Ok(Ok(Some(email))) => {
            let _ = state
                .store
                .append_audit_event("admin", "admin.reset_password", &user_id);
            render_admin_page_with_reset(
                &state,
                StatusCode::OK,
                None,
                Some((&email, &temp_pw)),
                None,
            )
            .await
        }
        Ok(Ok(None)) => {
            render_admin_page(
                &state,
                StatusCode::NOT_FOUND,
                None,
                Some("User account not found."),
            )
            .await
        }
        Ok(Err(err)) => {
            render_admin_page(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                Some(&format!("Failed to reset user password: {err}")),
            )
            .await
        }
        Err(_) => {
            render_admin_page(
                &state,
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                Some("Password hashing task failed."),
            )
            .await
        }
    }
}

async fn render_admin_page(
    state: &AdminState,
    status: StatusCode,
    created_invite: Option<(&str, &str, i64)>,
    error_msg: Option<&str>,
) -> Response {
    render_admin_page_with_reset(state, status, created_invite, None, error_msg).await
}

async fn render_admin_page_with_reset(
    state: &AdminState,
    status: StatusCode,
    created_invite: Option<(&str, &str, i64)>,
    reset_password: Option<(&str, &str)>,
    error_msg: Option<&str>,
) -> Response {
    let online_keys = state.hub.online_connection_keys();
    let stats = match state.store.load_admin_stats(&online_keys) {
        Ok(s) => s,
        Err(err) => {
            return plain_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed to load admin stats: {err}"),
            );
        }
    };
    let (csrf_token, csrf_cookie) = issue_csrf_cookie(&state.config, "admin");
    let html = render_admin_html(
        &csrf_token,
        &stats,
        created_invite,
        reset_password,
        error_msg,
    );
    html_response(status, html, Some(csrf_cookie))
}

fn issue_admin_session_cookie(config: &RelayConfig) -> String {
    let exp = now_unix_secs() + SESSION_TTL_SECS;
    let payload = format!("admin|{exp}");
    let sig = sign_hmac(&config.jwt_secret, &payload);
    let value = format!("{payload}|{sig}");
    format!(
        "{ADMIN_COOKIE_NAME}={value}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}{}",
        secure_attr(config)
    )
}

fn verify_admin_session(config: &RelayConfig, headers: &HeaderMap) -> bool {
    let Some(raw) = extract_cookie(headers, ADMIN_COOKIE_NAME) else {
        return false;
    };
    let parts: Vec<&str> = raw.splitn(3, '|').collect();
    if parts.len() != 3 || parts[0] != "admin" {
        return false;
    }
    let Ok(exp) = parts[1].parse::<i64>() else {
        return false;
    };
    if now_unix_secs() > exp {
        return false;
    }
    let expected = sign_hmac(&config.jwt_secret, &format!("admin|{}", parts[1]));
    bool::from(parts[2].as_bytes().ct_eq(expected.as_bytes()))
}

fn issue_csrf_cookie(config: &RelayConfig, subject: &str) -> (String, String) {
    let mut bytes = [0_u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = URL_SAFE_NO_PAD.encode(bytes);
    let exp = now_unix_secs() + CSRF_TTL_SECS;
    let payload = format!("{token}|{subject}|{exp}");
    let sig = sign_hmac(&config.jwt_secret, &payload);
    let cookie = format!(
        "{ADMIN_CSRF_COOKIE_NAME}={payload}|{sig}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age={CSRF_TTL_SECS}{}",
        secure_attr(config)
    );
    (token, cookie)
}

fn verify_csrf_cookie(
    config: &RelayConfig,
    headers: &HeaderMap,
    expected_subject: &str,
    submitted_token: &str,
) -> bool {
    let Some(raw) = extract_cookie(headers, ADMIN_CSRF_COOKIE_NAME) else {
        return false;
    };
    let parts: Vec<&str> = raw.splitn(4, '|').collect();
    if parts.len() != 4 {
        return false;
    }
    if parts[1] != expected_subject {
        return false;
    }
    let Ok(exp) = parts[2].parse::<i64>() else {
        return false;
    };
    if now_unix_secs() > exp {
        return false;
    }
    let payload = format!("{}|{}|{}", parts[0], parts[1], parts[2]);
    let expected_sig = sign_hmac(&config.jwt_secret, &payload);
    if !bool::from(parts[3].as_bytes().ct_eq(expected_sig.as_bytes())) {
        return false;
    }
    bool::from(parts[0].as_bytes().ct_eq(submitted_token.trim().as_bytes()))
}

fn sign_hmac(secret: &str, message: &str) -> String {
    let mut inner = Sha256::new();
    inner.update(secret.as_bytes());
    inner.update(b":admin:");
    inner.update(message.as_bytes());
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(secret.as_bytes());
    outer.update(inner_hash);
    URL_SAFE_NO_PAD.encode(outer.finalize())
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie_header = headers.get(COOKIE)?.to_str().ok()?;
    for pair in cookie_header.split(';') {
        if let Some((k, v)) = pair.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn secure_attr(config: &RelayConfig) -> &'static str {
    if config.public_base_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    }
}

fn apply_security_headers(resp: &mut Response) {
    resp.headers_mut()
        .insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp.headers_mut().insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

fn html_response(status: StatusCode, html: String, set_cookie: Option<String>) -> Response {
    let mut resp = (status, html).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    apply_security_headers(&mut resp);
    if let Some(cookie) = set_cookie {
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(SET_COOKIE, val);
        }
    }
    resp
}

fn not_found_no_store() -> Response {
    let mut resp = (StatusCode::NOT_FOUND, "not found").into_response();
    apply_security_headers(&mut resp);
    resp
}

fn plain_no_store(status: StatusCode, msg: &str) -> Response {
    let mut resp = (status, msg.to_owned()).into_response();
    apply_security_headers(&mut resp);
    resp
}

fn rate_limited_no_store(retry_after: u64) -> Response {
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        "too many attempts, please retry later",
    )
        .into_response();
    apply_security_headers(&mut resp);
    if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(RETRY_AFTER, val);
    }
    resp
}

fn redirect_no_store(location: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    apply_security_headers(&mut resp);
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(LOCATION, val);
    }
    resp
}

fn redirect_with_cookie(location: &str, cookie: String) -> Response {
    let mut resp = redirect_no_store(location);
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, val);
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

pub(crate) const ADMIN_CSS: &str = r#"
:root{--bg:#09090b;--card:#111114;--elev:#18181b;--border:rgba(244,244,245,.08);--border-s:#27272a;--text:#f4f4f5;--muted:#a1a1aa;--emerald:#10b981;--emerald-bg:rgba(16,185,129,.14);--red:#ef4444;--red-bg:rgba(239,68,68,.14)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:14px;line-height:1.5;padding:28px 16px}
.auth-wrap{max-width:440px;margin:0 auto}
.wrap{max-width:1040px;margin:0 auto}
.brand{display:flex;align-items:center;gap:10px}
.brand-gap{margin-bottom:18px}
.logo{width:32px;height:32px;border-radius:8px;background:var(--emerald-bg);border:1px solid rgba(16,185,129,.35);color:var(--emerald);display:grid;place-items:center}
.brand-name{font-weight:600;font-size:16px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:20px;margin-bottom:16px}
.notice{border-color:rgba(16,185,129,.45);background:linear-gradient(180deg,rgba(16,185,129,.08),var(--card))}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px}
.kpi-label{font-size:12px;color:var(--muted)}
.kpi-val{font-size:26px;font-weight:600;margin:4px 0}
.kpi-sub{font-size:12px;color:var(--muted)}
h2,h3{margin:0 0 10px;font-weight:600}
p{margin:0 0 10px;color:var(--muted)}
label{display:flex;flex-direction:column;gap:5px;margin-bottom:12px;font-size:13px;color:var(--muted)}
input{width:100%;padding:9px 11px;border-radius:6px;border:1px solid var(--border-s);background:var(--bg);color:var(--text);font-size:13px}
.form-row{display:grid;grid-template-columns:1fr 120px 120px auto;gap:10px;align-items:end}
button{padding:9px 14px;border-radius:6px;border:1px solid transparent;background:var(--emerald);color:#022c22;font-weight:600;font-size:13px;cursor:pointer}
.btn-full{width:100%}
button.secondary{background:var(--elev);color:var(--text);border-color:var(--border-s)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;background:var(--bg);border:1px solid var(--border);padding:3px 7px;border-radius:5px;color:var(--emerald)}
.err{background:var(--red-bg);border:1px solid rgba(239,68,68,.35);color:#fca5a5;padding:9px 12px;border-radius:8px;margin-bottom:12px;font-size:13px}
.msg-ok{background:var(--emerald-bg);border:1px solid rgba(16,185,129,.35);color:var(--emerald);padding:9px 12px;border-radius:8px;margin-bottom:12px;font-size:13px}
.msg-err{background:var(--red-bg);border:1px solid rgba(239,68,68,.35);color:#fca5a5;padding:9px 12px;border-radius:8px;margin-bottom:12px;font-size:13px}
.nav-link{display:inline-flex;align-items:center;padding:9px 14px;border-radius:6px;border:1px solid var(--border-s);background:var(--elev);color:var(--text);font-weight:600;font-size:13px;text-decoration:none}
.nav-link:hover{border-color:var(--emerald);color:var(--emerald)}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--border);font-size:13px}
th{color:var(--muted);font-size:12px;font-weight:500}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--border-s);background:var(--elev);color:var(--muted)}
.pill.on{color:var(--emerald);background:var(--emerald-bg);border-color:rgba(16,185,129,.35)}
.pill-warn{color:#fbbf24;border-color:rgba(251,191,36,.35)}
.pill-danger{color:#fca5a5;border-color:rgba(239,68,68,.35)}
.inline-form{margin:0}
.form-inline-label{margin:0}
.row-actions,.cell-actions{display:flex;gap:6px;flex-wrap:wrap}
.kpi-pre{white-space:pre-wrap;margin-top:4px;max-width:460px}
.btn-sm{padding:4px 8px;font-size:11px}
button.btn-sm-danger{color:#fca5a5}
@media(max-width:780px){.kpi-grid,.form-row{grid-template-columns:1fr}}
"#;

const LOGO_SVG: &str = r#"<div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19V5l8 7 8-7v14"/></svg></div>"#;

fn render_admin_login_html(
    csrf_token: &str,
    error_msg: Option<&str>,
    totp_required: bool,
) -> String {
    let esc_csrf = html_escape(csrf_token);
    let err_html = error_msg
        .map(|m| format!(r#"<p class="err">{}</p>"#, html_escape(m)))
        .unwrap_or_default();
    let totp_field = if totp_required {
        r#"<label>TOTP Code<input type="text" name="totp_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>"#
    } else {
        ""
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Meldkin Admin Sign In</title>
<link rel="stylesheet" href="/assets/admin.css">
</head>
<body><div class="auth-wrap">
<div class="brand brand-gap">{LOGO_SVG}<span class="brand-name">Meldkin Admin Reports</span></div>
<div class="card">
<h2>Owner Sign In</h2>
<p>Restricted operator analytics &amp; invite management.</p>
{err_html}
<form method="post" action="/admin/login">
  <input type="hidden" name="csrf_token" value="{esc_csrf}">
  <label>Admin Token<input type="password" name="admin_token" required autofocus></label>
  {totp_field}
  <button type="submit" class="btn-full">Sign In</button>
</form>
</div></div></body></html>"#
    )
}

fn render_admin_html(
    csrf_token: &str,
    stats: &AdminStats,
    created_invite: Option<(&str, &str, i64)>,
    reset_password: Option<(&str, &str)>,
    error_msg: Option<&str>,
) -> String {
    let esc_csrf = html_escape(csrf_token);
    let err_html = error_msg
        .map(|m| format!(r#"<p class="err">{}</p>"#, html_escape(m)))
        .unwrap_or_default();

    let created_banner = if let Some((code, label, max_uses)) = created_invite {
        format!(
            r#"<div class="card notice">
  <h3>Beta Invite Created ({})</h3>
  <p>Copy this one-time invite code (max uses: {max_uses}):</p>
  <p><code>{}</code></p>
</div>"#,
            html_escape(if label.is_empty() { "unlabeled" } else { label }),
            html_escape(code),
        )
    } else if let Some((email, temp_pw)) = reset_password {
        format!(
            r#"<div class="card notice">
  <h3>Temporary Password Issued</h3>
  <p>One-time temporary password for <code>{}</code> (will not be shown again; user should change it in <code>/account</code> after signing in):</p>
  <p><code>{}</code></p>
</div>"#,
            html_escape(email),
            html_escape(temp_pw),
        )
    } else {
        String::new()
    };

    let mut daily_rows = String::new();
    for d in &stats.daily_totals {
        let total = d.ok_count + d.offline_count + d.rate_limited_count + d.error_count;
        daily_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&d.day_utc),
            d.active_users,
            total,
            d.ok_count,
            d.offline_count,
            d.rate_limited_count,
            d.error_count
        ));
    }
    if daily_rows.is_empty() {
        daily_rows.push_str(r#"<tr><td colspan="7">No MCP traffic recorded yet.</td></tr>"#);
    }

    let mut user_rows = String::new();
    for u in &stats.user_usage_7d {
        let total = u.ok_count_7d + u.offline_count_7d + u.rate_limited_count_7d + u.error_count_7d;
        let online_pill = if u.online_devices > 0 {
            format!(
                r#"<span class="pill on">{} online</span>"#,
                u.online_devices
            )
        } else {
            r#"<span class="pill">0 online</span>"#.to_owned()
        };
        let esc_uid = html_escape(&u.user_id);
        let is_unlim = u.plan == "unlimited";
        let plan_pill = if is_unlim {
            r#"<span class="pill on">unlimited</span>"#
        } else {
            r#"<span class="pill">free</span>"#
        };
        let (target_plan, btn_label, btn_cls) = if is_unlim {
            ("free", "Set Free", "secondary")
        } else {
            ("unlimited", "Upgrade Unlimited", "")
        };
        user_rows.push_str(&format!(
            r#"<tr><td>{}</td><td>{plan_pill}</td><td>{} ({})</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class="cell-actions"><form method="post" action="/admin/users/{esc_uid}/plan" class="inline-form"><input type="hidden" name="csrf_token" value="{esc_csrf}"><input type="hidden" name="plan" value="{target_plan}"><button type="submit" class="{btn_cls} btn-sm">{btn_label}</button></form><form method="post" action="/admin/users/{esc_uid}/reset-password" class="inline-form"><input type="hidden" name="csrf_token" value="{esc_csrf}"><button type="submit" class="secondary btn-sm">Reset Password</button></form></td></tr>"#,
            html_escape(&u.email),
            u.device_count,
            online_pill,
            total,
            u.ok_count_7d,
            u.offline_count_7d,
            u.rate_limited_count_7d
        ));
    }
    if user_rows.is_empty() {
        user_rows.push_str(r#"<tr><td colspan="8">No registered users yet.</td></tr>"#);
    }

    let mut inv_rows = String::new();
    for inv in &stats.invites {
        let label = if inv.label.is_empty() {
            "-"
        } else {
            inv.label.as_str()
        };
        let status = if inv.revoked_at.is_some() {
            "Revoked"
        } else if inv.used_count >= inv.max_uses {
            "Exhausted"
        } else {
            "Active"
        };
        inv_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}/{}</td><td>{}</td></tr>",
            html_escape(label),
            inv.used_count,
            inv.max_uses,
            status
        ));
    }
    if inv_rows.is_empty() {
        inv_rows.push_str(r#"<tr><td colspan="3">No beta invites created yet.</td></tr>"#);
    }

    let mut fb_rows = String::new();
    for fb in &stats.feedback_items {
        let esc_id = html_escape(&fb.id);
        let esc_cat = html_escape(&fb.category);
        let esc_title = html_escape(&fb.title);
        let esc_msg = html_escape(&fb.message);
        let esc_who = fb
            .user_email
            .as_deref()
            .map(html_escape)
            .unwrap_or_else(|| "anonymous".to_owned());
        let esc_meta = html_escape(&format!(
            "{} / {}",
            if fb.app_version.is_empty() {
                "-"
            } else {
                &fb.app_version
            },
            if fb.os.is_empty() { "-" } else { &fb.os }
        ));
        let status_pill = match fb.status.as_str() {
            "resolved" => r#"<span class="pill on">resolved</span>"#,
            "reviewed" => r#"<span class="pill">reviewed</span>"#,
            _ => r#"<span class="pill pill-warn">new</span>"#,
        };
        let cat_pill = if fb.category == "bug" {
            r#"<span class="pill pill-danger">bug</span>"#.to_owned()
        } else {
            format!(r#"<span class="pill">{esc_cat}</span>"#)
        };
        fb_rows.push_str(&format!(
            r#"<tr>
  <td>{cat_pill}<br><span class="kpi-sub">{esc_meta}</span></td>
  <td><strong>{esc_title}</strong><div class="kpi-sub kpi-pre">{esc_msg}</div></td>
  <td>{esc_who}</td>
  <td>{status_pill}</td>
  <td>
    <div class="row-actions">
      <form method="post" action="/admin/feedback/{esc_id}/status" class="inline-form">
        <input type="hidden" name="csrf_token" value="{esc_csrf}">
        <input type="hidden" name="status" value="reviewed">
        <button type="submit" class="secondary btn-sm">Review</button>
      </form>
      <form method="post" action="/admin/feedback/{esc_id}/status" class="inline-form">
        <input type="hidden" name="csrf_token" value="{esc_csrf}">
        <input type="hidden" name="status" value="resolved">
        <button type="submit" class="btn-sm">Resolve</button>
      </form>
      <form method="post" action="/admin/feedback/{esc_id}/delete" class="inline-form">
        <input type="hidden" name="csrf_token" value="{esc_csrf}">
        <button type="submit" class="secondary btn-sm btn-sm-danger">Delete</button>
      </form>
    </div>
  </td>
</tr>"#
        ));
    }
    if fb_rows.is_empty() {
        fb_rows.push_str(r#"<tr><td colspan="5">No feedback submitted yet.</td></tr>"#);
    }

    let active_devices = stats.total_devices - stats.revoked_devices;
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Meldkin Admin Dashboard</title>
<link rel="stylesheet" href="/assets/admin.css">
</head>
<body><div class="wrap">
<div class="card row">
  <div class="brand">{LOGO_SVG}<div><div class="brand-name">Meldkin Admin &amp; Usage Reports</div></div></div>
  <div class="row-actions">
    <a href="/admin/audit" class="nav-link">Audit Log</a>
    <form method="post" action="/admin/logout"><input type="hidden" name="csrf_token" value="{esc_csrf}"><button type="submit" class="secondary">Sign Out</button></form>
  </div>
</div>
{err_html}
{created_banner}
<div class="kpi-grid">
  <div class="kpi"><div class="kpi-label">Registered Users</div><div class="kpi-val">{}</div><div class="kpi-sub">OAuth clients: {}</div></div>
  <div class="kpi"><div class="kpi-label">Online Devices</div><div class="kpi-val">{}</div><div class="kpi-sub">Active: {} / Total: {}</div></div>
  <div class="kpi"><div class="kpi-label">Active Users (DAU / WAU)</div><div class="kpi-val">{} / {}</div><div class="kpi-sub">Today / Last 7 days</div></div>
  <div class="kpi"><div class="kpi-label">MCP Requests</div><div class="kpi-val">{} / {}</div><div class="kpi-sub">Today / Last 7 days</div></div>
</div>

<div class="card">
  <h3>Create Beta Invite Code</h3>
  <form method="post" action="/admin/invites" class="form-row">
    <input type="hidden" name="csrf_token" value="{esc_csrf}">
    <label class="form-inline-label">Label<input type="text" name="label" placeholder="e.g. reddit-batch-1"></label>
    <label class="form-inline-label">Max Uses<input type="number" name="max_uses" value="5" min="1" max="1000"></label>
    <label class="form-inline-label">TTL (days)<input type="number" name="ttl_days" value="14" min="1" max="365"></label>
    <button type="submit">Generate Invite</button>
  </form>
</div>

<div class="card">
  <h3>Daily MCP Frequency (Last 14 Days UTC)</h3>
  <table><thead><tr><th>Day (UTC)</th><th>Active Users</th><th>Total Calls</th><th>OK</th><th>Offline</th><th>Rate Limited</th><th>Error</th></tr></thead><tbody>{daily_rows}</tbody></table>
</div>

<div class="card">
  <h3>Users &amp; 7-Day Frequency</h3>
  <table><thead><tr><th>Email</th><th>Plan</th><th>Devices</th><th>7d Calls</th><th>OK</th><th>Offline</th><th>429</th><th>Actions</th></tr></thead><tbody>{user_rows}</tbody></table>
</div>

<div class="card">
  <h3>User Feedback &amp; Bug Reports ({} new)</h3>
  <table><thead><tr><th>Type / Client</th><th>Title &amp; Message</th><th>User</th><th>Status</th><th>Actions</th></tr></thead><tbody>{fb_rows}</tbody></table>
</div>

<div class="card">
  <h3>Beta Invites</h3>
  <table><thead><tr><th>Label</th><th>Used / Max</th><th>Status</th></tr></thead><tbody>{inv_rows}</tbody></table>
</div>
</div></body></html>"#,
        stats.total_users,
        stats.total_oauth_clients,
        stats.online_devices,
        active_devices,
        stats.total_devices,
        stats.dau_today,
        stats.wau_7d,
        stats.requests_today,
        stats.requests_7d,
        stats.new_feedback_count,
    )
}

fn format_utc(secs: i64) -> String {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn render_admin_audit_html(chain: (u64, bool), events: &[AuditEventRecord]) -> String {
    let (count, valid) = chain;
    let chain_status = if valid {
        format!(r#"<p class="msg-ok">Chain valid: {count} entries</p>"#)
    } else {
        r#"<p class="msg-err">Chain INVALID: tampering detected</p>"#.to_owned()
    };

    let mut rows = String::new();
    for ev in events {
        let short_hash: String = ev.entry_hash.chars().take(12).collect();
        rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}...</code></td></tr>",
            ev.id,
            html_escape(&format_utc(ev.created_at)),
            html_escape(&ev.actor),
            html_escape(&ev.action),
            html_escape(&ev.target),
            html_escape(&short_hash),
        ));
    }
    if rows.is_empty() {
        rows.push_str(r#"<tr><td colspan="6">No audit events recorded yet.</td></tr>"#);
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Meldkin Admin Audit</title>
<link rel="icon" href="/favicon.ico">
<link rel="icon" type="image/png" href="/icon.png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="stylesheet" href="/assets/admin.css">
</head>
<body><div class="wrap">
<div class="card row">
  <div class="brand">{LOGO_SVG}<div><div class="brand-name">Meldkin Admin Audit</div></div></div>
</div>
<p><a href="/admin">Back to dashboard</a></p>
<div class="card">
  {chain_status}
  <p class="kpi-sub">Entry hashes are truncated SHA-256 digests chained to the previous entry.</p>
  <table><thead><tr><th>ID</th><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>Entry hash</th></tr></thead><tbody>{rows}</tbody></table>
</div>
</div></body></html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use std::collections::HashSet;
    use tower::ServiceExt;

    fn make_config(db_path: std::path::PathBuf, admin_token: Option<&str>) -> Arc<RelayConfig> {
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
            admin_token: admin_token.map(ToOwned::to_owned),
            admin_totp_secret: None,
        })
    }

    fn extract_hidden_csrf(html: &str) -> String {
        let marker = r#"name="csrf_token" value=""#;
        let start = html.find(marker).expect("csrf hidden") + marker.len();
        let end = html[start..].find('"').expect("end quote") + start;
        html[start..end].to_owned()
    }

    fn extract_cookie_header(resp: &Response) -> String {
        resp.headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|raw| raw.split(';').next())
            .collect::<Vec<_>>()
            .join("; ")
    }

    #[tokio::test]
    async fn admin_disabled_returns_404_and_auth_protects_stats_and_invites() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("admin.db")).expect("open");
        let hub = RoutingHub::new();

        // 1. Disabled when MELDKIN_ADMIN_TOKEN is unset -> 404.
        let disabled_app = build_router(
            make_config(tmp.path().join("admin.db"), None),
            store.clone(),
            hub.clone(),
        );
        let resp_404 = disabled_app
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);

        // 2. Enabled -> unauthenticated /admin redirects to /admin/login.
        let app = build_router(
            make_config(tmp.path().join("admin.db"), Some("super-secret-admin-tok")),
            store.clone(),
            hub,
        );
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(unauth.status(), StatusCode::SEE_OTHER);

        // 3. Wrong admin token -> 401.
        let login_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/login")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        let csrf_cookie = extract_cookie_header(&login_page);
        let login_html = String::from_utf8(
            to_bytes(login_page.into_body(), 1024 * 1024)
                .await
                .expect("body")
                .to_vec(),
        )
        .expect("utf8");
        let csrf = extract_hidden_csrf(&login_html);

        let bad_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &csrf_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("admin_token=wrong&csrf_token={csrf}")))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

        // 4. Valid admin login -> GET /admin shows stats & POST /admin/invites creates mk_inv_.
        let good_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &csrf_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "admin_token=super-secret-admin-tok&csrf_token={csrf}"
                    )))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(good_login.status(), StatusCode::SEE_OTHER);
        let session_cookie = extract_cookie_header(&good_login);

        let dash = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .header(COOKIE, &session_cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(dash.status(), StatusCode::OK);
        let dash_csrf_cookie = extract_cookie_header(&dash);
        let dash_html = String::from_utf8(
            to_bytes(dash.into_body(), 1024 * 1024)
                .await
                .expect("body")
                .to_vec(),
        )
        .expect("utf8");
        assert!(dash_html.contains("Meldkin Admin"));
        let dash_csrf = extract_hidden_csrf(&dash_html);

        let create_inv = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/invites")
                    .header(COOKIE, format!("{session_cookie}; {dash_csrf_cookie}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "label=owner-batch&max_uses=3&ttl_days=7&csrf_token={dash_csrf}"
                    )))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(create_inv.status(), StatusCode::OK);
        let inv_html = String::from_utf8(
            to_bytes(create_inv.into_body(), 1024 * 1024)
                .await
                .expect("body")
                .to_vec(),
        )
        .expect("utf8");
        assert!(inv_html.contains("mk_inv_"));
    }

    #[tokio::test]
    async fn admin_escapes_and_manages_feedback() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("admin_fb.db");
        let store = SqliteStore::open(&db_path).expect("open");
        let hub = RoutingHub::new();

        let crate::store::sqlite::FeedbackSubmitOutcome::Created(fb_id) = store
            .submit_feedback_atomic(&crate::store::sqlite::NewFeedbackInput {
                user_id: None,
                device_id: None,
                ip_hash: "ip-1".to_owned(),
                category: "bug".to_owned(),
                title: "<script>alert(1)</script>".to_owned(),
                message: "Details with <b>html</b> payload".to_owned(),
                content_hash: "hash-xss".to_owned(),
                app_version: "0.1.4".to_owned(),
                os: "windows".to_owned(),
            })
            .expect("submit")
        else {
            panic!("expected Created");
        };

        let app = build_router(
            make_config(db_path, Some("admin-tok-fb")),
            store.clone(),
            hub,
        );

        let login_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let csrf_cookie = extract_cookie_header(&login_page);
        let login_html = String::from_utf8(
            to_bytes(login_page.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let csrf = extract_hidden_csrf(&login_html);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &csrf_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "admin_token=admin-tok-fb&csrf_token={csrf}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let session_cookie = extract_cookie_header(&login_res);

        let dash = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .header(COOKIE, &session_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dash_csrf_cookie = extract_cookie_header(&dash);
        let dash_html = String::from_utf8(
            to_bytes(dash.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(!dash_html.contains("<script>alert(1)</script>"));
        assert!(dash_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        let dash_csrf = extract_hidden_csrf(&dash_html);

        let resolve_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/feedback/{fb_id}/status"))
                    .header(COOKIE, format!("{session_cookie}; {dash_csrf_cookie}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "status=resolved&csrf_token={dash_csrf}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resolve_res.status(), StatusCode::SEE_OTHER);
        assert_eq!(store.load_admin_stats(&[]).unwrap().new_feedback_count, 0);

        let del_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/feedback/{fb_id}/delete"))
                    .header(COOKIE, format!("{session_cookie}; {dash_csrf_cookie}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("csrf_token={dash_csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::SEE_OTHER);
        assert_eq!(store.load_admin_stats(&[]).unwrap().feedback_items.len(), 0);
    }

    #[tokio::test]
    async fn admin_toggles_user_plan_between_free_and_unlimited() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("admin_plan.db");
        let store = SqliteStore::open(&db_path).expect("open");
        let user = store
            .create_user("tester@meldkin.dev", "strongpass123")
            .expect("user");
        assert!(!store.is_user_unlimited(&user.id).expect("check"));

        let hub = RoutingHub::new();
        let app = build_router(
            make_config(db_path, Some("admin-tok-plan")),
            store.clone(),
            hub.clone(),
        );

        let login_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let csrf_cookie = extract_cookie_header(&login_page);
        let login_html = String::from_utf8(
            to_bytes(login_page.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let csrf = extract_hidden_csrf(&login_html);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &csrf_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "admin_token=admin-tok-plan&csrf_token={csrf}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let session_cookie = extract_cookie_header(&login_res);

        let dash = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .header(COOKIE, &session_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dash_csrf_cookie = extract_cookie_header(&dash);
        let dash_html = String::from_utf8(
            to_bytes(dash.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(dash_html.contains("tester@meldkin.dev"));
        let dash_csrf = extract_hidden_csrf(&dash_html);

        // Nonexistent user returns 404 Not Found with clear error message.
        let missing_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/nonexistent-user-id/plan")
                    .header(COOKIE, format!("{session_cookie}; {dash_csrf_cookie}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("plan=unlimited&csrf_token={dash_csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_res.status(), StatusCode::NOT_FOUND);
        let missing_html = String::from_utf8(
            to_bytes(missing_res.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(missing_html.contains("User account not found."));

        // Upgrade user to unlimited and connect 2 devices simultaneously.
        let upgrade_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/users/{}/plan", user.id))
                    .header(COOKIE, format!("{session_cookie}; {dash_csrf_cookie}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("plan=unlimited&csrf_token={dash_csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upgrade_res.status(), StatusCode::SEE_OTHER);
        assert!(store.is_user_unlimited(&user.id).expect("unlimited"));

        let (_c1, conn1, _rx1) = hub
            .try_register_connection(user.id.clone(), "dev-1".to_owned(), "D1".to_owned(), 0)
            .expect("dev 1");
        let (_c2, conn2, _rx2) = hub
            .try_register_connection(user.id.clone(), "dev-2".to_owned(), "D2".to_owned(), 0)
            .expect("dev 2");
        // Make dev-2 more recently active so dev-1 is evicted on downgrade.
        conn1
            .last_activity_ms
            .store(1_000, std::sync::atomic::Ordering::Relaxed);
        conn2
            .last_activity_ms
            .store(2_000, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(hub.list_online_device_ids(&user.id).len(), 2);

        // Downgrading to free immediately enforces max_active_devices_per_user (1).
        let downgrade_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/users/{}/plan", user.id))
                    .header(COOKIE, format!("{session_cookie}; {dash_csrf_cookie}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("plan=free&csrf_token={dash_csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(downgrade_res.status(), StatusCode::SEE_OTHER);
        assert!(!store.is_user_unlimited(&user.id).expect("free again"));
        let remaining = hub.list_online_device_ids(&user.id);
        assert_eq!(remaining.len(), 1);
        assert!(remaining.contains("dev-2"));
        assert!(*conn1.disconnect_tx.borrow());
        assert!(!*conn2.disconnect_tx.borrow());
    }

    #[tokio::test]
    async fn admin_resets_user_password_and_old_password_stops_working() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("admin-pw.db")).expect("open");
        let user = store
            .create_user("pwuser@meldkin.dev", "initial-pw-1234")
            .expect("user");
        let config = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "https://mcp.meldkin.com".to_owned(),
            jwt_secret: "admin-pw-secret".to_owned(),
            db_path: tmp.path().join("admin-pw.db"),
            allowed_redirect_hosts: HashSet::new(),
            allow_localhost_redirect: false,
            rate_limit_per_min: 60,
            max_active_devices_per_user: 1,
            ws_idle_timeout_secs: 0,
            beta_signup_enabled: true,
            admin_token: Some("admin-secret-pw".to_owned()),
            admin_totp_secret: None,
        });
        let app = build_router(config, store.clone(), RoutingHub::new());

        let login_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let login_csrf_cookie = extract_cookie_header(&login_page);
        let login_html = String::from_utf8(
            to_bytes(login_page.into_body(), 128 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let login_csrf = extract_hidden_csrf(&login_html);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &login_csrf_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "admin_token=admin-secret-pw&csrf_token={login_csrf}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let session_cookie = extract_cookie_header(&login_res);

        let dash_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/admin")
                    .header(COOKIE, &session_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dash_csrf_cookie = extract_cookie_header(&dash_res);
        let dash_html = String::from_utf8(
            to_bytes(dash_res.into_body(), 128 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let dash_csrf = extract_hidden_csrf(&dash_html);

        let reset_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/users/{}/reset-password", user.id))
                    .header(COOKIE, format!("{session_cookie}; {dash_csrf_cookie}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("csrf_token={dash_csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reset_res.status(), StatusCode::OK);
        let reset_html = String::from_utf8(
            to_bytes(reset_res.into_body(), 128 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(reset_html.contains("Temporary Password Issued"));
        let pw_marker = "<p><code>Mk-";
        let pw_start = reset_html.find(pw_marker).expect("temp pw") + "<p><code>".len();
        let pw_end = pw_start + reset_html[pw_start..].find("</code>").unwrap();
        let temp_pw = &reset_html[pw_start..pw_end];

        assert!(store
            .authenticate_user("pwuser@meldkin.dev", "initial-pw-1234")
            .is_err());
        assert!(store
            .authenticate_user("pwuser@meldkin.dev", temp_pw)
            .is_ok());

        // Missing user returns 404.
        let not_found_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/nonexistent-id/reset-password")
                    .header(COOKIE, format!("{session_cookie}; {dash_csrf_cookie}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("csrf_token={dash_csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found_res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn admin_audit_requires_session_and_renders_events() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");

        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("admin_audit.db");
        let store = SqliteStore::open(&db_path).expect("open");
        store
            .append_audit_event("admin", "admin.login", "admin")
            .expect("append 1");
        store
            .append_audit_event("user-1", "device.revoke", "dev-1")
            .expect("append 2");

        let app = build_router(
            make_config(db_path, Some("admin-tok-audit")),
            store,
            RoutingHub::new(),
        );

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/audit")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            unauth.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("/admin/login")
        );

        let login_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let csrf_cookie = extract_cookie_header(&login_page);
        let login_html = String::from_utf8(
            to_bytes(login_page.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let csrf = extract_hidden_csrf(&login_html);

        let login_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &csrf_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "admin_token=admin-tok-audit&csrf_token={csrf}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let session_cookie = extract_cookie_header(&login_res);

        let audit_res = app
            .oneshot(
                Request::builder()
                    .uri("/admin/audit")
                    .header(COOKIE, &session_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(audit_res.status(), StatusCode::OK);
        let audit_html = String::from_utf8(
            to_bytes(audit_res.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(audit_html.contains("/assets/admin.css"));
        assert!(audit_html.contains("Chain valid"));
        assert!(audit_html.contains("admin.login"));
        assert!(audit_html.contains("device.revoke"));
        assert!(audit_html.contains("dev-1"));
    }

    #[test]
    fn totp_matches_rfc6238_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59 / 30), "287082");
        assert_eq!(totp_code(secret, 1_111_111_109 / 30), "081804");
        assert_eq!(totp_code(secret, 1_234_567_890 / 30), "005924");
        assert_eq!(totp_code(secret, 2_000_000_000 / 30), "279037");
        assert_eq!(verify_totp_code(secret, "287082", 59), Some(1));
        assert_eq!(verify_totp_code(secret, "000000", 59), None);
        assert_eq!(verify_totp_code(secret, "12345", 59), None);
        assert_eq!(verify_totp_code(secret, "abcdef", 59), None);
    }

    #[tokio::test]
    async fn admin_login_with_totp_enabled() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("admin_totp.db");
        let store = SqliteStore::open(&db_path).expect("open");
        let secret = b"12345678901234567890".to_vec();
        let config = Arc::new(RelayConfig {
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
            admin_token: Some("admin-totp-tok".to_owned()),
            admin_totp_secret: Some(secret.clone()),
        });
        let app = build_router(config, store, RoutingHub::new());

        let login_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_page.status(), StatusCode::OK);
        let csrf_cookie = extract_cookie_header(&login_page);
        let login_html = String::from_utf8(
            to_bytes(login_page.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(login_html.contains(r#"name="totp_code""#));
        let csrf = extract_hidden_csrf(&login_html);

        // Wrong TOTP code -> 401 with Invalid TOTP message.
        let wrong_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &csrf_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "admin_token=admin-totp-tok&totp_code=000000&csrf_token={csrf}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_res.status(), StatusCode::UNAUTHORIZED);
        let wrong_csrf_cookie = extract_cookie_header(&wrong_res);
        let wrong_html = String::from_utf8(
            to_bytes(wrong_res.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(wrong_html.contains("Invalid TOTP"));
        let next_csrf = extract_hidden_csrf(&wrong_html);

        // Valid TOTP code -> 303 redirect to /admin.
        let step = now_unix_secs().div_euclid(30);
        let code = totp_code(&secret, step);
        let ok_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &wrong_csrf_cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "admin_token=admin-totp-tok&totp_code={code}&csrf_token={next_csrf}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            ok_res.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("/admin")
        );

        // Replaying the same TOTP code -> 401 with already used message.
        let login_page2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let csrf_cookie2 = extract_cookie_header(&login_page2);
        let login_html2 = String::from_utf8(
            to_bytes(login_page2.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let csrf2 = extract_hidden_csrf(&login_html2);

        let replay_res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(COOKIE, &csrf_cookie2)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "admin_token=admin-totp-tok&totp_code={code}&csrf_token={csrf2}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_res.status(), StatusCode::UNAUTHORIZED);
        let replay_html = String::from_utf8(
            to_bytes(replay_res.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(replay_html.contains("already used"));
    }
}
