//! OAuth 2.1 Authorization & Consent endpoint (`GET/POST /oauth/authorize`).

use axum::extract::{Query, State};
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, X_FRAME_OPTIONS};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use url::Url;

use crate::oauth::OAuthState;
use crate::store::sqlite::{AuthCodeInput, DeviceRecord};

const AUTH_CODE_TTL_SECS: i64 = 60;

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
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub allowed_roots: String,
}

/// `GET /oauth/authorize`: validates client, exact `redirect_uri`, PKCE `S256`,
/// and renders the hardened HTML login + consent screen.
pub async fn get_authorize(
    State(state): State<OAuthState>,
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
    let html = render_consent_html(
        &client.client_id,
        &client.client_name,
        &q.redirect_uri,
        &scope,
        &state_param,
        &q.code_challenge,
        &[],
        None,
    );
    html_response(StatusCode::OK, html)
}

/// `POST /oauth/authorize`: authenticates user via `spawn_blocking` Argon2,
/// validates device ownership, issues a 60s single-use code, and redirects.
pub async fn post_authorize(
    State(state): State<OAuthState>,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    if form.code_challenge_method != "S256" || form.code_challenge.trim().is_empty() {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "code_challenge_method=S256 is required",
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

    let store_clone = state.store.clone();
    let email = form.email.clone();
    let password = form.password.clone();
    let auth_res =
        tokio::task::spawn_blocking(move || store_clone.authenticate_user(&email, &password)).await;

    let user = match auth_res {
        Ok(Ok(u)) => u,
        Ok(Err(_)) => {
            let html = render_consent_html(
                &client.client_id,
                &client.client_name,
                &form.redirect_uri,
                &normalize_scopes(&form.scope),
                &form.state,
                &form.code_challenge,
                &[],
                Some("Invalid email or password."),
            );
            return html_response(StatusCode::UNAUTHORIZED, html);
        }
        Err(_) => {
            return plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "authentication task failed",
            );
        }
    };

    let Ok(devices) = state.store.list_user_devices(&user.id) else {
        return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "failed to load devices");
    };
    if devices.is_empty() {
        return plain_error(
            StatusCode::BAD_REQUEST,
            "no active devices registered for this user",
        );
    }

    let selected_device_id = if form.device_id.trim().is_empty() {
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
                &devices,
                Some("Select a target device to authorize."),
            );
            return html_response(StatusCode::OK, html);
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

    let scope = normalize_scopes(&form.scope);
    let allowed_roots: Vec<String> = form
        .allowed_roots
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    let raw_code = generate_random_token();
    if state
        .store
        .create_auth_code(AuthCodeInput {
            raw_code: raw_code.clone(),
            client_id: client.client_id,
            user_id: user.id,
            device_id: selected_device_id,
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

#[allow(clippy::too_many_arguments)]
fn render_consent_html(
    client_id: &str,
    client_name: &str,
    redirect_uri: &str,
    scope: &str,
    state: &str,
    code_challenge: &str,
    devices: &[DeviceRecord],
    error_msg: Option<&str>,
) -> String {
    let esc_client_id = html_escape(client_id);
    let esc_client_name = html_escape(client_name);
    let esc_redirect_uri = html_escape(redirect_uri);
    let esc_scope = html_escape(scope);
    let esc_state = html_escape(state);
    let esc_challenge = html_escape(code_challenge);

    let err_html = error_msg
        .map(|m| format!(r#"<p class="err">{}</p>"#, html_escape(m)))
        .unwrap_or_default();

    let device_field = if devices.is_empty() {
        r#"<label>Device ID (optional if you have one device)
          <input type="text" name="device_id" placeholder="Device ID">
        </label>"#
            .to_owned()
    } else {
        let mut opts = String::new();
        for d in devices {
            opts.push_str(&format!(
                r#"<option value="{}">{} ({})</option>"#,
                html_escape(&d.id),
                html_escape(&d.name),
                html_escape(&d.id)
            ));
        }
        format!(r#"<label>Device<select name="device_id">{opts}</select></label>"#)
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Authorize Meldkin MCP</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #f1f5f9; padding: 32px; }}
    .card {{ max-width: 460px; margin: 0 auto; background: #1e293b; padding: 24px; border-radius: 8px; border: 1px solid #334155; }}
    label {{ display: flex; flex-direction: column; gap: 4px; margin-bottom: 12px; font-size: 0.9rem; }}
    input, select {{ padding: 8px; border-radius: 6px; border: 1px solid #334155; background: #0f172a; color: #f1f5f9; }}
    button {{ width: 100%; padding: 10px; border: none; border-radius: 6px; background: #2563eb; color: #fff; font-weight: 600; cursor: pointer; }}
    .err {{ color: #fca5a5; }}
  </style>
</head>
<body>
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
      <label>Email<input type="email" name="email" required></label>
      <label>Password<input type="password" name="password" required></label>
      {device_field}
      <label>Scopes (space-separated)<input type="text" name="scope" value="{esc_scope}"></label>
      <label>Allowed Roots (optional, comma-separated)<input type="text" name="allowed_roots" placeholder="Leave blank for all roots"></label>
      <button type="submit">Approve &amp; Connect</button>
    </form>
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

fn html_response(status: StatusCode, html: String) -> Response {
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
    resp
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
        });
        let app = Router::new()
            .route("/oauth/authorize", get(get_authorize))
            .with_state(OAuthState { config: cfg, store });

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
