//! OAuth 2.1 Authorization & Consent endpoint (`GET/POST /oauth/authorize`).

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::account::{issue_session_cookie, verify_session_user};
use crate::oauth::OAuthState;
use crate::store::sqlite::{now_unix_secs, AuthCodeInput, DeviceRecord};

const AUTH_CODE_TTL_SECS: i64 = 60;
const CSRF_TTL_SECS: i64 = 600;
const CSRF_COOKIE_NAME: &str = "meldkin_auth_csrf";

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeForm {
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub state: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub device_ids: Vec<String>,
    #[serde(default)]
    pub allowed_roots: String,
}

fn parse_authorize_form(body: &[u8]) -> AuthorizeForm {
    let mut form = AuthorizeForm {
        client_id: String::new(),
        redirect_uri: String::new(),
        scope: String::new(),
        state: String::new(),
        code_challenge: String::new(),
        code_challenge_method: String::new(),
        csrf_token: String::new(),
        email: String::new(),
        password: String::new(),
        device_id: String::new(),
        device_ids: Vec::new(),
        allowed_roots: String::new(),
    };
    for (k, v) in url::form_urlencoded::parse(body) {
        match k.as_ref() {
            "client_id" => form.client_id = v.into_owned(),
            "redirect_uri" => form.redirect_uri = v.into_owned(),
            "scope" => form.scope = v.into_owned(),
            "state" => form.state = v.into_owned(),
            "code_challenge" => form.code_challenge = v.into_owned(),
            "code_challenge_method" => form.code_challenge_method = v.into_owned(),
            "csrf_token" => form.csrf_token = v.into_owned(),
            "email" => form.email = v.into_owned(),
            "password" => form.password = v.into_owned(),
            "device_id" => form.device_id = v.into_owned(),
            "device_ids" => {
                let id = v.trim().to_owned();
                if !id.is_empty() && !form.device_ids.contains(&id) {
                    form.device_ids.push(id);
                }
            }
            "allowed_roots" => form.allowed_roots = v.into_owned(),
            _ => {}
        }
    }
    form
}

/// `GET /oauth/authorize`: validates client, exact `redirect_uri`, PKCE `S256`,
/// and renders the hardened HTML login + consent screen.
pub async fn get_authorize(
    State(state): State<OAuthState>,
    headers: HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if q.response_type != "code" {
        return plain_error(StatusCode::BAD_REQUEST, "response_type must be 'code'");
    }
    if q.code_challenge_method != "S256" || q.code_challenge.trim().is_empty() {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "code_challenge_method=S256 and non-empty code_challenge are required",
        );
    }

    let Ok(client) = state.store.get_oauth_client(&q.client_id) else {
        return plain_error(StatusCode::BAD_REQUEST, "unknown client_id");
    };

    // Exact string match against registered redirect_uris (no wildcard or prefix match).
    if !client.redirect_uris.iter().any(|u| u == &q.redirect_uri) {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "redirect_uri does not match registered client",
        );
    }

    let scope = normalize_scopes(q.scope.as_deref().unwrap_or("mcp:read"));
    let state_param = q.state.unwrap_or_default();
    let (csrf_token, cookie_header) = issue_csrf_pair(
        &state.config.jwt_secret,
        &state.config.public_base_url,
        &client.client_id,
        &q.redirect_uri,
        &q.code_challenge,
    );
    let (logged_in_email, devices, online_ids, device_roots) =
        if let Some(uid) = verify_session_user(&state.store, &state.config.jwt_secret, &headers) {
            if let Ok(Some(user)) = state.store.get_user_by_id(&uid) {
                let mut devs = state.store.list_user_devices(&user.id).unwrap_or_default();
                let online = state.hub.list_online_device_ids(&user.id);
                let droots = state.hub.list_user_device_roots(&user.id);
                sort_devices_online_first(&mut devs, &online);
                (Some(user.email), devs, online, droots)
            } else {
                (
                    None,
                    Vec::new(),
                    std::collections::HashSet::new(),
                    std::collections::HashMap::new(),
                )
            }
        } else {
            (
                None,
                Vec::new(),
                std::collections::HashSet::new(),
                std::collections::HashMap::new(),
            )
        };

    let html = render_consent_html(
        &client.client_id,
        &client.client_name,
        &q.redirect_uri,
        &scope,
        &state_param,
        &q.code_challenge,
        &csrf_token,
        &devices,
        &online_ids,
        &device_roots,
        logged_in_email.as_deref(),
        None,
    );
    html_response_with_cookie(StatusCode::OK, html, Some(&cookie_header))
}

/// `POST /oauth/authorize`: validates signed CSRF binding from GET, authenticates user via
/// `spawn_blocking` Argon2, validates device ownership, issues a 60s single-use code, and redirects.
pub async fn post_authorize(
    State(state): State<OAuthState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = parse_authorize_form(&body);
    if form.code_challenge_method != "S256" || form.code_challenge.trim().is_empty() {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "code_challenge_method=S256 is required",
        );
    }

    if !verify_csrf_binding(
        &headers,
        &state.config.jwt_secret,
        &form.csrf_token,
        &form.client_id,
        &form.redirect_uri,
        &form.code_challenge,
    ) {
        return plain_error(
            StatusCode::FORBIDDEN,
            "invalid or missing OAuth authorize CSRF token",
        );
    }

    let Ok(client) = state.store.get_oauth_client(&form.client_id) else {
        return plain_error(StatusCode::BAD_REQUEST, "unknown client_id");
    };

    if !client.redirect_uris.iter().any(|u| u == &form.redirect_uri) {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "redirect_uri does not match registered client",
        );
    }

    let session_user = verify_session_user(&state.store, &state.config.jwt_secret, &headers)
        .and_then(|uid| state.store.get_user_by_id(&uid).ok().flatten());

    let (user, newly_signed_in_cookie) = if let Some(u) = session_user {
        (u, None)
    } else {
        let store_clone = state.store.clone();
        let email = form.email.clone();
        let password = form.password.clone();
        let auth_res =
            tokio::task::spawn_blocking(move || store_clone.authenticate_user(&email, &password))
                .await;

        match auth_res {
            Ok(Ok(u)) => {
                let session_gen = state
                    .store
                    .user_session_gen(&u.id)
                    .unwrap_or(None)
                    .unwrap_or(1);
                let cookie = issue_session_cookie(&state.config, &u.id, session_gen);
                (u, Some(cookie))
            }
            Ok(Err(_)) => {
                let empty_online = std::collections::HashSet::new();
                let empty_roots = std::collections::HashMap::new();
                let html = render_consent_html(
                    &client.client_id,
                    &client.client_name,
                    &form.redirect_uri,
                    &normalize_scopes(&form.scope),
                    &form.state,
                    &form.code_challenge,
                    &form.csrf_token,
                    &[],
                    &empty_online,
                    &empty_roots,
                    None,
                    Some("Invalid email or password."),
                );
                return html_response_with_cookie(StatusCode::UNAUTHORIZED, html, None);
            }
            Err(_) => {
                return plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "authentication task failed",
                );
            }
        }
    };

    let Ok(mut devices) = state.store.list_user_devices(&user.id) else {
        return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "failed to load devices");
    };
    if devices.is_empty() {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "no active devices registered for this user",
        );
    }
    let online_ids = state.hub.list_online_device_ids(&user.id);
    let device_roots = state.hub.list_user_device_roots(&user.id);
    sort_devices_online_first(&mut devices, &online_ids);

    for dev_id in &form.device_ids {
        if !devices.iter().any(|d| d.id == *dev_id) {
            return plain_error(
                StatusCode::FORBIDDEN,
                "selected device_id does not belong to authenticated user",
            );
        }
    }

    let (selected_device_id, allowed_devices) = if !form.device_ids.is_empty() {
        let candidate = form.device_id.trim();
        let default_dev = if candidate.is_empty() {
            if form.device_ids.len() == 1 {
                form.device_ids[0].clone()
            } else {
                let html = render_consent_html(
                    &client.client_id,
                    &client.client_name,
                    &form.redirect_uri,
                    &normalize_scopes(&form.scope),
                    &form.state,
                    &form.code_challenge,
                    &form.csrf_token,
                    &devices,
                    &online_ids,
                    &device_roots,
                    Some(&user.email),
                    Some("Select a default device from the authorized devices."),
                );
                return html_response_with_cookie(
                    StatusCode::OK,
                    html,
                    newly_signed_in_cookie.as_deref(),
                );
            }
        } else if !form.device_ids.iter().any(|d| d == candidate) {
            let html = render_consent_html(
                &client.client_id,
                &client.client_name,
                &form.redirect_uri,
                &normalize_scopes(&form.scope),
                &form.state,
                &form.code_challenge,
                &form.csrf_token,
                &devices,
                &online_ids,
                &device_roots,
                Some(&user.email),
                Some("Default device must be included in the authorized devices."),
            );
            return html_response_with_cookie(
                StatusCode::OK,
                html,
                newly_signed_in_cookie.as_deref(),
            );
        } else {
            candidate.to_owned()
        };
        let devs = if form.device_ids.len() > 1 {
            form.device_ids.clone()
        } else {
            Vec::new()
        };
        (default_dev, devs)
    } else {
        let default_dev = if form.device_id.trim().is_empty() {
            if devices.len() == 1 {
                devices[0].id.clone()
            } else {
                let html = render_consent_html(
                    &client.client_id,
                    &client.client_name,
                    &form.redirect_uri,
                    &normalize_scopes(&form.scope),
                    &form.state,
                    &form.code_challenge,
                    &form.csrf_token,
                    &devices,
                    &online_ids,
                    &device_roots,
                    Some(&user.email),
                    Some("Select a target device to authorize."),
                );
                return html_response_with_cookie(
                    StatusCode::OK,
                    html,
                    newly_signed_in_cookie.as_deref(),
                );
            }
        } else {
            let candidate = form.device_id.trim();
            if !devices.iter().any(|d| d.id == candidate) {
                return plain_error(
                    StatusCode::FORBIDDEN,
                    "selected device_id does not belong to authenticated user",
                );
            }
            candidate.to_owned()
        };
        (default_dev, Vec::new())
    };

    let scope = normalize_scopes(&form.scope);
    let allowed_roots: Vec<String> = form
        .allowed_roots
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    let active_gens = state
        .store
        .active_device_oauth_gens(&user.id)
        .unwrap_or_default();
    let allowed_device_gens: Vec<(String, i64)> = if allowed_devices.is_empty() {
        active_gens
            .get(&selected_device_id)
            .map(|&g| vec![(selected_device_id.clone(), g)])
            .unwrap_or_default()
    } else {
        allowed_devices
            .iter()
            .filter_map(|id| active_gens.get(id).map(|&g| (id.clone(), g)))
            .collect()
    };

    let raw_code = generate_random_token();
    if state
        .store
        .create_auth_code(AuthCodeInput {
            raw_code: raw_code.clone(),
            client_id: client.client_id,
            user_id: user.id,
            device_id: selected_device_id,
            allowed_devices,
            allowed_device_gens,
            scope,
            allowed_roots,
            code_challenge: form.code_challenge,
            redirect_uri: form.redirect_uri.clone(),
            ttl_secs: AUTH_CODE_TTL_SECS,
        })
        .is_err()
    {
        return plain_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to issue authorization code",
        );
    }

    let Ok(mut redirect_url) = Url::parse(&form.redirect_uri) else {
        return plain_error(StatusCode::BAD_REQUEST, "invalid redirect_uri");
    };
    {
        let mut pairs = redirect_url.query_pairs_mut();
        pairs.append_pair("code", &raw_code);
        if !form.state.is_empty() {
            pairs.append_pair("state", &form.state);
        }
    }

    let Ok(location) = HeaderValue::from_str(redirect_url.as_str()) else {
        return plain_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid redirect location",
        );
    };
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut().insert(LOCATION, location);
    resp
}

fn normalize_scopes(raw: &str) -> String {
    let mut out = Vec::new();
    for part in raw.split_whitespace() {
        if (part == "mcp:read" || part == "mcp:inbox") && !out.contains(&part) {
            out.push(part);
        }
    }
    if out.is_empty() {
        "mcp:read".to_owned()
    } else {
        out.join(" ")
    }
}

fn generate_random_token() -> String {
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sort_devices_online_first(
    devices: &mut [DeviceRecord],
    online_ids: &std::collections::HashSet<String>,
) {
    devices.sort_by_key(|d| usize::from(!online_ids.contains(&d.id)));
}

pub(crate) const AUTHORIZE_CSS: &str = r#"
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #09090b; color: #f4f4f5; padding: 32px 16px; font-size: 14px; line-height: 1.5; }
.wrap { max-width: 460px; margin: 0 auto; }
.brand { display: flex; align-items: center; gap: 10px; margin-bottom: 18px; font-weight: 600; font-size: 16px; }
.logo { width: 32px; height: 32px; border-radius: 8px; background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.35); color: #10b981; display: grid; place-items: center; }
.card { background: #111114; padding: 22px; border-radius: 12px; border: 1px solid rgba(244, 244, 245, 0.08); }
h2 { margin: 0 0 8px; font-size: 18px; }
p { margin: 0 0 14px; color: #a1a1aa; font-size: 13px; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: #09090b; border: 1px solid rgba(244, 244, 245, 0.08); padding: 2px 6px; border-radius: 5px; color: #10b981; }
label { display: flex; flex-direction: column; gap: 5px; margin-bottom: 12px; font-size: 13px; color: #a1a1aa; }
input, select { width: 100%; padding: 9px 11px; border-radius: 6px; border: 1px solid #27272a; background: #09090b; color: #f4f4f5; font-size: 13px; }
.dev-list { margin-bottom: 12px; display: flex; flex-direction: column; gap: 6px; }
.dev-list .lbl { font-size: 13px; color: #a1a1aa; }
.dev-check { flex-direction: row; align-items: center; gap: 8px; margin: 0; font-size: 12px; color: #e4e4e7; }
.dev-check input { width: auto; }
button { width: 100%; padding: 10px; border: none; border-radius: 6px; background: #10b981; color: #022c22; font-weight: 600; cursor: pointer; margin-top: 4px; }
.err { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35); color: #fca5a5; padding: 9px 12px; border-radius: 8px; margin-bottom: 12px; font-size: 13px; }
"#;

#[allow(clippy::too_many_arguments)]
fn render_consent_html(
    client_id: &str,
    client_name: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    code_challenge: &str,
    csrf_token: &str,
    devices: &[DeviceRecord],
    online_ids: &std::collections::HashSet<String>,
    device_roots: &std::collections::HashMap<
        String,
        Option<Vec<meldkin_protocol::envelope::DeviceRootSummary>>,
    >,
    logged_in_email: Option<&str>,
    error_msg: Option<&str>,
) -> String {
    let esc_client_id = html_escape(client_id);
    let esc_client_name = html_escape(client_name);
    let esc_redirect_uri = html_escape(redirect_uri);
    let esc_scope = html_escape(scope);
    let esc_state = html_escape(state);
    let esc_challenge = html_escape(code_challenge);
    let esc_csrf = html_escape(csrf_token);

    let err_html = error_msg
        .map(|m| format!(r#"<p class="err">{}</p>"#, html_escape(m)))
        .unwrap_or_default();

    let auth_fields = if let Some(email) = logged_in_email {
        format!(r#"<p>Signed in as <code>{}</code></p>"#, html_escape(email))
    } else {
        r#"<label>Email<input type="email" name="email" required></label>
        <label>Password<input type="password" name="password" required></label>"#
            .to_owned()
    };

    let device_field = if devices.is_empty() {
        r#"<label>Device ID (optional if you have one device)
          <input type="text" name="device_id" placeholder="Device ID">
        </label>"#
            .to_owned()
    } else if devices.len() == 1 {
        let d = &devices[0];
        let status_tag = if online_ids.contains(&d.id) {
            "Online"
        } else {
            "Offline"
        };
        format!(
            r#"<label>Device<select name="device_id"><option value="{}">{} [{}] ({})</option></select></label>"#,
            html_escape(&d.id),
            html_escape(&d.name),
            status_tag,
            html_escape(&d.id)
        )
    } else {
        let mut checks = String::new();
        let mut opts = String::new();
        for d in devices {
            let is_online = online_ids.contains(&d.id);
            let status_tag = if is_online { "Online" } else { "Offline" };
            let roots_hint = match device_roots.get(&d.id) {
                Some(Some(rs)) if rs.is_empty() => "no roots".to_owned(),
                Some(Some(rs)) => rs
                    .iter()
                    .map(|r| html_escape(&r.id))
                    .collect::<Vec<_>>()
                    .join(", "),
                Some(None) => "legacy client".to_owned(),
                None => "offline".to_owned(),
            };
            checks.push_str(&format!(
                r#"<label class="dev-check"><input type="checkbox" name="device_ids" value="{}" checked> <span>{} [{}] ({}) — {}</span></label>"#,
                html_escape(&d.id),
                html_escape(&d.name),
                status_tag,
                html_escape(&d.id),
                roots_hint
            ));
            opts.push_str(&format!(
                r#"<option value="{}">{} [{}] ({})</option>"#,
                html_escape(&d.id),
                html_escape(&d.name),
                status_tag,
                html_escape(&d.id)
            ));
        }
        format!(
            r#"<div class="dev-list"><span class="lbl">Authorized Devices</span>{checks}</div>
            <label>Default Device (for tools without a root parameter)<select name="device_id">{opts}</select></label>"#
        )
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Authorize Meldkin MCP</title>
  <link rel="icon" href="/favicon.ico" sizes="any">
  <link rel="icon" type="image/png" href="/icon.png">
  <link rel="stylesheet" href="/assets/authorize.css">
</head>
<body>
  <div class="wrap">
    <div class="brand">
      <div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19V5l8 7 8-7v14"/></svg></div>
      <span>Meldkin OAuth 2.1 Consent</span>
    </div>
    <div class="card">
      <h2>Authorize {esc_client_name}</h2>
      <p>Client ID: <code>{esc_client_id}</code></p>
      {err_html}
      <form method="post" action="/oauth/authorize">
        <input type="hidden" name="client_id" value="{esc_client_id}">
        <input type="hidden" name="redirect_uri" value="{esc_redirect_uri}">
        <input type="hidden" name="state" value="{esc_state}">
        <input type="hidden" name="code_challenge" value="{esc_challenge}">
        <input type="hidden" name="code_challenge_method" value="S256">
        <input type="hidden" name="csrf_token" value="{esc_csrf}">
        {auth_fields}
        {device_field}
        <label>Scopes (space-separated)<input type="text" name="scope" value="{esc_scope}"></label>
        <label>Allowed Roots (optional, comma-separated)<input type="text" name="allowed_roots" placeholder="Leave blank for all roots"></label>
        <button type="submit">Approve &amp; Connect</button>
      </form>
    </div>
  </div>
</body>
</html>"#
    )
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

fn html_response_with_cookie(
    status: StatusCode,
    html: String,
    set_cookie: Option<&str>,
) -> Response {
    let mut resp = (status, html).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    if let Some(cookie) = set_cookie {
        if let Ok(val) = HeaderValue::from_str(cookie) {
            headers.insert(SET_COOKIE, val);
        }
    }
    resp
}

fn issue_csrf_pair(
    secret: &str,
    public_base_url: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
) -> (String, String) {
    let csrf_token = generate_random_token();
    let exp = now_unix_secs() + CSRF_TTL_SECS;
    let sig = sign_csrf_payload(
        secret,
        &csrf_token,
        exp,
        client_id,
        redirect_uri,
        code_challenge,
    );
    let secure_attr = if public_base_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{CSRF_COOKIE_NAME}={csrf_token}.{exp}.{sig}; HttpOnly; SameSite=Lax; Path=/oauth/authorize; Max-Age={CSRF_TTL_SECS}{secure_attr}"
    );
    (csrf_token, cookie)
}

fn verify_csrf_binding(
    headers: &HeaderMap,
    secret: &str,
    form_csrf: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
) -> bool {
    if form_csrf.trim().is_empty() {
        return false;
    }
    let Some(raw_cookie) = extract_cookie(headers, CSRF_COOKIE_NAME) else {
        return false;
    };
    let mut parts = raw_cookie.splitn(3, '.');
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
    let expected_sig = sign_csrf_payload(
        secret,
        cookie_csrf,
        exp,
        client_id,
        redirect_uri,
        code_challenge,
    );
    sig.len() == expected_sig.len() && bool::from(sig.as_bytes().ct_eq(expected_sig.as_bytes()))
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

fn sign_csrf_payload(
    secret: &str,
    csrf_token: &str,
    exp: i64,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
) -> String {
    let msg = format!("{csrf_token}|{exp}|{client_id}|{redirect_uri}|{code_challenge}");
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

fn plain_error(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_owned()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelayConfig;
    use crate::store::sqlite::{OAuthClientRecord, SqliteStore};
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use axum::routing::get;
    use axum::Router;
    use std::collections::HashSet;
    use std::sync::Arc;
    use tower::ServiceExt;

    #[tokio::test]
    async fn consent_screen_escapes_xss_and_sets_frame_headers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("relay.db")).expect("open");
        store
            .insert_oauth_client(&OAuthClientRecord {
                client_id: "c1".to_owned(),
                client_name: "<script>alert(1)</script>".to_owned(),
                redirect_uris: vec!["https://claude.ai/cb".to_owned()],
            })
            .expect("client");

        let cfg = Arc::new(RelayConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: "https://mcp.meldkin.com".to_owned(),
            jwt_secret: "secret".to_owned(),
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
        let app = Router::new()
            .route("/oauth/authorize", get(get_authorize))
            .with_state(OAuthState {
                config: cfg,
                store,
                hub: crate::hub::state::RoutingHub::new(),
                rate_limiter: crate::hub::rate_limit::RateLimiter::new(),
            });

        let req = Request::builder()
            .uri("/oauth/authorize?response_type=code&client_id=c1&redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&state=%22%3E%3Csvg%2Fonload%3Dalert(1)%3E&code_challenge=abc&code_challenge_method=S256")
            .body(Body::empty())
            .expect("req");
        let resp = app.oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            resp.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
            "frame-ancestors 'none'"
        );

        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("body");
        let html = String::from_utf8(bytes.to_vec()).expect("utf8");
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<svg/onload=alert(1)>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}
