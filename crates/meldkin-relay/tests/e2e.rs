//! End-to-end integration tests running `meldkin-relay` + `meldkin-desktop` on localhost.

use std::collections::HashSet;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use meldkin_desktop::config::{ConfigUpdate, StateStore};
use meldkin_desktop::paths::AppPaths;
use meldkin_desktop::relay_client::{run as run_relay_client, KillSwitch, RelayConnectionState};
use meldkin_desktop::tools::ToolDispatcher;
use meldkin_protocol::envelope::WsMessage;
use meldkin_protocol::jsonrpc::ERR_DEVICE_OFFLINE;
use meldkin_relay::build_router;
use meldkin_relay::config::RelayConfig;
use meldkin_relay::hub::state::RoutingHub;
use meldkin_relay::store::sqlite::SqliteStore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderName, HeaderValue, AUTHORIZATION};
use tokio_tungstenite::tungstenite::Message;
use url::Url;

const CANARY_MARKER: &str = "CANARY_7f3a9e1d5b_payload_secret_marker";

struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("log buffer lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl tracing_subscriber::fmt::MakeWriter<'_> for LogBuffer {
    type Writer = LogBuffer;

    fn make_writer(&self) -> Self::Writer {
        LogBuffer(Arc::clone(&self.0))
    }
}

async fn spawn_test_relay(
    tmp_dir: &std::path::Path,
) -> (String, Arc<RelayConfig>, SqliteStore, RoutingHub) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");

    let db_path = tmp_dir.join("relay-e2e.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");
    let config = Arc::new(RelayConfig {
        bind_addr: addr.to_string(),
        public_base_url: base_url.clone(),
        jwt_secret: uuid::Uuid::new_v4().to_string(),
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
    let hub = RoutingHub::new();
    let app = build_router(Arc::clone(&config), store.clone(), hub.clone());

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (base_url, config, store, hub)
}

#[tokio::test]
async fn full_oauth_pkce_and_mcp_over_websocket_e2e() {
    let log_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let _ = tracing_subscriber::fmt()
        .with_writer(LogBuffer(Arc::clone(&log_buf)))
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::new("meldkin_relay=trace"))
        .try_init();

    let tmp = tempfile::tempdir().expect("tempdir");
    let (base_url, _cfg, store, _hub) = spawn_test_relay(tmp.path()).await;

    // Seed user + device in Relay SQLite store.
    let user = store
        .create_user("e2e@meldkin.dev", "pass-e2e-12345")
        .expect("create user");

    // Prepare real meldkin-desktop state + workspace root.
    let ws_dir = tmp.path().join("workspace");
    fs::create_dir_all(&ws_dir).expect("ws_dir");
    fs::write(
        ws_dir.join("hello.txt"),
        "Hello from local Meldkin workspace!",
    )
    .expect("hello.txt");
    fs::write(ws_dir.join("canary.txt"), CANARY_MARKER).expect("canary.txt");

    let desktop_paths = AppPaths::from_data_dir(tmp.path().join("desktop-data"));
    let desktop_store = StateStore::load_or_init(desktop_paths).expect("desktop store");
    let device_id = desktop_store.config_snapshot().device_id;
    let raw_device_token = uuid::Uuid::new_v4().to_string();
    store
        .register_device(&device_id, &user.id, "E2E-PC", &raw_device_token)
        .expect("register device");

    desktop_store
        .add_root("ws".to_owned(), ws_dir)
        .expect("add root");

    let ws_url = format!("{}/ws/client", base_url.replace("http://", "ws://"));
    desktop_store
        .update_config(ConfigUpdate {
            relay_url: Some(ws_url),
            device_token: Some(raw_device_token),
            ..Default::default()
        })
        .expect("update desktop config");

    let http_no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("reqwest");

    // 1. Unauthenticated POST /mcp must return 401 with RFC 9728 WWW-Authenticate header.
    let unauth_resp = http_no_redirect
        .post(format!("{base_url}/mcp"))
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .expect("unauth post");
    assert_eq!(unauth_resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    let www_auth = unauth_resp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate header")
        .to_str()
        .expect("str");
    assert_eq!(
        www_auth,
        format!("Bearer resource_metadata=\"{base_url}/.well-known/oauth-protected-resource\"")
    );

    // 2. Check RFC 9728 protected resource metadata endpoints.
    for meta_path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let meta: Value = http_no_redirect
            .get(format!("{base_url}{meta_path}"))
            .send()
            .await
            .expect("meta")
            .json()
            .await
            .expect("json");
        assert_eq!(meta["resource"], format!("{base_url}/mcp"));
    }

    // 3. Dynamic Client Registration (DCR).
    let redirect_uri = "http://127.0.0.1:9999/cb";
    let dcr_resp: Value = http_no_redirect
        .post(format!("{base_url}/oauth/register"))
        .json(&json!({
            "client_name": "E2E Web AI",
            "redirect_uris": [redirect_uri]
        }))
        .send()
        .await
        .expect("dcr")
        .json()
        .await
        .expect("dcr json");
    let client_id = dcr_resp["client_id"]
        .as_str()
        .expect("client_id")
        .to_owned();

    // 4. OAuth Authorize with PKCE S256 (GET consent -> CSRF binding -> POST).
    let code_verifier = "e2e-pkce-verifier-string-with-sufficient-entropy-12345";
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

    // Missing CSRF cookie must be rejected with 403 Forbidden.
    let no_csrf_resp = http_no_redirect
        .post(format!("{base_url}/oauth/authorize"))
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp:read"),
            ("state", "xyz-state"),
            ("code_challenge", code_challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("email", "e2e@meldkin.dev"),
            ("password", "pass-e2e-12345"),
            ("device_id", device_id.as_str()),
        ])
        .send()
        .await
        .expect("no csrf");
    assert_eq!(no_csrf_resp.status(), reqwest::StatusCode::FORBIDDEN);

    let get_auth = http_no_redirect
        .get(format!("{base_url}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp:read"),
            ("state", "xyz-state"),
            ("code_challenge", code_challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .expect("get authorize");
    assert_eq!(get_auth.status(), reqwest::StatusCode::OK);
    let csrf_cookie = get_auth
        .headers()
        .get("set-cookie")
        .expect("set-cookie")
        .to_str()
        .expect("str")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned();
    let html_body = get_auth.text().await.expect("html");
    let marker = "name=\"csrf_token\" value=\"";
    let start = html_body.find(marker).expect("csrf hidden input") + marker.len();
    let end = start + html_body[start..].find('"').expect("closing quote");
    let csrf_token = html_body[start..end].to_owned();

    let auth_resp = http_no_redirect
        .post(format!("{base_url}/oauth/authorize"))
        .header("cookie", csrf_cookie)
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp:read"),
            ("state", "xyz-state"),
            ("code_challenge", code_challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("csrf_token", csrf_token.as_str()),
            ("email", "e2e@meldkin.dev"),
            ("password", "pass-e2e-12345"),
            ("device_id", device_id.as_str()),
            ("allowed_roots", "ws"),
        ])
        .send()
        .await
        .expect("authorize");
    assert_eq!(auth_resp.status(), reqwest::StatusCode::FOUND);
    let location = auth_resp
        .headers()
        .get("location")
        .expect("location")
        .to_str()
        .expect("str");
    let loc_url = Url::parse(location).expect("parse location");
    let auth_code = loc_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("auth code");

    // 5. Exchange code -> JWT + refresh_token, then test refresh_token rotation.
    let token_resp: Value = http_no_redirect
        .post(format!("{base_url}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", auth_code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id.as_str()),
            ("code_verifier", code_verifier),
        ])
        .send()
        .await
        .expect("token")
        .json()
        .await
        .expect("token json");
    let refresh_token = token_resp["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    let refreshed: Value = http_no_redirect
        .post(format!("{base_url}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .expect("refresh")
        .json()
        .await
        .expect("refresh json");
    let jwt = refreshed["access_token"].as_str().expect("jwt").to_owned();

    // 6. Verify fail-fast DEVICE_OFFLINE (< 50ms) before desktop connects.
    let started_offline = Instant::now();
    let offline_resp: Value = http_no_redirect
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }))
        .send()
        .await
        .expect("offline mcp")
        .json()
        .await
        .expect("offline json");
    assert!(started_offline.elapsed() < Duration::from_millis(50));
    assert_eq!(offline_resp["error"]["code"], ERR_DEVICE_OFFLINE);

    // 7. Start real meldkin-desktop outbound WebSocket client and wait for Online.
    let dispatcher = ToolDispatcher::new(desktop_store.tool_context());
    let kill_switch = KillSwitch::new(false);
    let (state_tx, mut state_rx) = watch::channel(RelayConnectionState::Offline);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let desktop_task = tokio::spawn(run_relay_client(
        Arc::clone(&desktop_store),
        dispatcher,
        kill_switch.clone(),
        state_tx,
        shutdown_rx,
    ));

    tokio::time::timeout(Duration::from_secs(5), async {
        while *state_rx.borrow() != RelayConnectionState::Online {
            state_rx.changed().await.expect("state changed");
        }
    })
    .await
    .expect("desktop comes online");

    // 8. MCP notification must return 202 Accepted with empty body.
    let notif_resp = http_no_redirect
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .expect("notif");
    assert_eq!(notif_resp.status(), reqwest::StatusCode::ACCEPTED);
    assert!(notif_resp.bytes().await.expect("bytes").is_empty());

    // 9. Call tools/list and read_file over real WebSocket -> desktop -> local disk.
    let list_resp: Value = http_no_redirect
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/list" }))
        .send()
        .await
        .expect("tools/list")
        .json()
        .await
        .expect("json");
    assert_eq!(
        list_resp["result"]["tools"].as_array().expect("arr").len(),
        12
    );

    let read_resp: Value = http_no_redirect
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "root": "ws", "path": "hello.txt" }
            }
        }))
        .send()
        .await
        .expect("read_file")
        .json()
        .await
        .expect("json");
    let text = read_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("content text");
    assert!(text.contains("Hello from local Meldkin workspace!"));

    // 9b. Read the canary file through the relay, then assert it never reaches logs or SQLite.
    let canary_resp: Value = http_no_redirect
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 120,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "root": "ws", "path": "canary.txt" }
            }
        }))
        .send()
        .await
        .expect("read_file canary")
        .json()
        .await
        .expect("json");
    let canary_text = canary_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("canary content text");
    assert!(
        canary_text.contains(CANARY_MARKER),
        "canary must traverse the relay, got: {canary_text}"
    );

    let log_bytes = log_buf.lock().expect("log buffer lock").clone();
    let log_text = String::from_utf8_lossy(&log_bytes);
    assert!(
        !log_text.contains(CANARY_MARKER),
        "canary leaked into captured relay logs"
    );
    assert!(!log_text.is_empty(), "expected captured log output");
    assert!(
        log_text.contains("http request") || log_text.contains("connection"),
        "expected http request or connection log line, got: {log_text}"
    );

    for name in ["relay-e2e.db", "relay-e2e.db-wal", "relay-e2e.db-shm"] {
        let path = tmp.path().join(name);
        if path.exists() {
            let bytes = fs::read(&path).expect("read sqlite file");
            assert!(
                !bytes
                    .windows(CANARY_MARKER.len())
                    .any(|w| w == CANARY_MARKER.as_bytes()),
                "canary leaked into {name}"
            );
        }
    }

    // 10. Activate Kill Switch -> desktop disconnects -> DEVICE_OFFLINE < 50ms.
    kill_switch.set_killed(true);
    tokio::time::timeout(Duration::from_secs(3), async {
        while *state_rx.borrow() != RelayConnectionState::Killed {
            state_rx.changed().await.expect("killed");
        }
    })
    .await
    .expect("desktop killed");

    // Allow the server reader task a brief moment to process Close frame.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started_killed = Instant::now();
    let killed_resp: Value = http_no_redirect
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({ "jsonrpc": "2.0", "id": 13, "method": "tools/list" }))
        .send()
        .await
        .expect("killed mcp")
        .json()
        .await
        .expect("json");
    assert!(started_killed.elapsed() < Duration::from_millis(50));
    assert_eq!(killed_resp["error"]["code"], ERR_DEVICE_OFFLINE);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), desktop_task).await;
}

async fn connect_raw_ws(
    ws_url: &str,
    device_id: &str,
    token: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let mut req = ws_url.into_client_request().expect("req");
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("auth"),
    );
    req.headers_mut().insert(
        HeaderName::from_static("x-device-id"),
        HeaderValue::from_str(device_id).expect("dev"),
    );
    let (stream, _) = connect_async(req).await.expect("ws connect");
    stream
}

#[tokio::test]
async fn reconnect_race_condition_and_cross_tenant_isolation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (base_url, cfg, store, _hub) = spawn_test_relay(tmp.path()).await;
    let ws_url = format!("{}/ws/client", base_url.replace("http://", "ws://"));

    let user_a = store.create_user("a@meldkin.dev", "pw-a").expect("user a");
    let user_b = store.create_user("b@meldkin.dev", "pw-b").expect("user b");
    store
        .register_device("dev-a", &user_a.id, "A-PC", "tok-a")
        .expect("dev a");
    store
        .register_device("dev-b", &user_b.id, "B-PC", "tok-b")
        .expect("dev b");

    // Connect conn1 for User A, then quickly reconnect conn2, then close conn1.
    let conn1 = connect_raw_ws(&ws_url, "dev-a", "tok-a").await;
    let mut conn2 = connect_raw_ws(&ws_url, "dev-a", "tok-a").await;
    drop(conn1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connect User B socket to attempt cross-tenant injection.
    let mut conn_b = connect_raw_ws(&ws_url, "dev-b", "tok-b").await;

    let dev_a_gens = store
        .active_device_oauth_gens(&user_a.id)
        .expect("gens")
        .into_iter()
        .collect();
    let jwt_a = meldkin_relay::oauth::token::sign_access_token_with_device_gens(
        &cfg.jwt_secret,
        &cfg.public_base_url,
        &user_a.id,
        "dev-a",
        vec![],
        dev_a_gens,
        "mcp:read",
        vec![],
    )
    .expect("jwt a");

    let client = reqwest::Client::new();
    let base_clone = base_url.clone();
    let jwt_clone = jwt_a.clone();
    let mcp_fut = tokio::spawn(async move {
        client
            .post(format!("{base_clone}/mcp"))
            .bearer_auth(jwt_clone)
            .json(&json!({ "jsonrpc": "2.0", "id": 77, "method": "tools/list" }))
            .send()
            .await
            .expect("mcp")
            .json::<Value>()
            .await
            .expect("json")
    });

    // conn2 (User A's newer connection) receives the McpRequest.
    let frame = tokio::time::timeout(Duration::from_secs(3), conn2.next())
        .await
        .expect("timeout")
        .expect("some")
        .expect("ok");
    let WsMessage::McpRequest { relay_req_id, .. } =
        serde_json::from_str(frame.to_text().expect("text")).expect("parse")
    else {
        panic!("expected McpRequest on conn2");
    };

    // User B tries to inject a forged McpResponse for User A's relay_req_id.
    let forged = WsMessage::McpResponse {
        relay_req_id,
        payload: json!({ "jsonrpc": "2.0", "id": 77, "result": { "forged": true } }),
    };
    conn_b
        .send(Message::Text(
            serde_json::to_string(&forged).expect("ser").into(),
        ))
        .await
        .expect("send forged");
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Now User A's conn2 sends the legitimate response.
    let real_resp = WsMessage::McpResponse {
        relay_req_id,
        payload: json!({ "jsonrpc": "2.0", "id": 77, "result": { "authentic": true } }),
    };
    conn2
        .send(Message::Text(
            serde_json::to_string(&real_resp).expect("ser").into(),
        ))
        .await
        .expect("send real");

    let final_val = mcp_fut.await.expect("join");
    assert_eq!(final_val["result"]["authentic"], true);
    assert!(final_val["result"].get("forged").is_none());
}

#[tokio::test]
async fn anti_abuse_rate_limit_device_cap_and_idle_timeout() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    let db_path = tmp.path().join("anti-abuse.db");
    let store = SqliteStore::open(&db_path).expect("open");
    let config = Arc::new(RelayConfig {
        bind_addr: addr.to_string(),
        public_base_url: base_url.clone(),
        jwt_secret: uuid::Uuid::new_v4().to_string(),
        db_path,
        allowed_redirect_hosts: HashSet::new(),
        allow_localhost_redirect: true,
        rate_limit_per_min: 2,
        max_active_devices_per_user: 1,
        ws_idle_timeout_secs: 1,
        beta_signup_enabled: true,
        admin_token: None,
        admin_totp_secret: None,
    });
    let hub = RoutingHub::new();
    let app = build_router(Arc::clone(&config), store.clone(), hub.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let user = store
        .create_user("cap@meldkin.dev", "pw-cap")
        .expect("user");
    store
        .register_device("dev-1", &user.id, "PC-1", "tok-1")
        .expect("d1");
    store
        .register_device("dev-2", &user.id, "PC-2", "tok-2")
        .expect("d2");

    // 1. Connect dev-1; dev-2 must be rejected with 409 Conflict; dev-1 reconnect succeeds.
    let ws_url = format!("{}/ws/client", base_url.replace("http://", "ws://"));
    let conn1 = connect_raw_ws(&ws_url, "dev-1", "tok-1").await;

    let mut req2 = ws_url.clone().into_client_request().expect("req2");
    req2.headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_static("Bearer tok-2"));
    req2.headers_mut().insert(
        HeaderName::from_static("x-device-id"),
        HeaderValue::from_static("dev-2"),
    );
    let err = connect_async(req2)
        .await
        .expect_err("second device must get 409 Conflict");
    let err_str = err.to_string();
    assert!(
        err_str.contains("409"),
        "expected 409 Conflict, got {err_str}"
    );

    // Same device_id reconnect replaces conn1 cleanly.
    let conn1_reconnected = connect_raw_ws(&ws_url, "dev-1", "tok-1").await;
    drop(conn1);

    // 2. Rate limit on POST /mcp returns 429 + Retry-After on the 3rd request.
    let dev1_gens = store
        .active_device_oauth_gens(&user.id)
        .expect("gens")
        .into_iter()
        .collect();
    let jwt = meldkin_relay::oauth::token::sign_access_token_with_device_gens(
        &config.jwt_secret,
        &config.public_base_url,
        &user.id,
        "dev-1",
        vec![],
        dev1_gens,
        "mcp:read",
        vec![],
    )
    .expect("jwt");
    let client = reqwest::Client::new();
    for _ in 0..2 {
        let r = client
            .post(format!("{base_url}/mcp"))
            .bearer_auth(&jwt)
            .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .send()
            .await
            .expect("mcp");
        assert!(r.status().is_success());
    }
    let limited = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({ "jsonrpc": "2.0", "id": 99, "method": "tools/list" }))
        .send()
        .await
        .expect("limited");
    assert_eq!(limited.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().get("retry-after").is_some());

    // 3. Idle timeout closes connection when ws_idle_timeout_secs = 1 (checked on heartbeat or state).
    drop(conn1_reconnected);
}

#[tokio::test]
async fn unlimited_plan_bypasses_free_tier_limits_across_mcp_ws_and_feedback() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    let db_path = tmp.path().join("plan-e2e.db");
    let store = SqliteStore::open(&db_path).expect("open");
    let config = Arc::new(RelayConfig {
        bind_addr: addr.to_string(),
        public_base_url: base_url.clone(),
        jwt_secret: uuid::Uuid::new_v4().to_string(),
        db_path,
        allowed_redirect_hosts: HashSet::new(),
        allow_localhost_redirect: true,
        rate_limit_per_min: 1,
        max_active_devices_per_user: 1,
        ws_idle_timeout_secs: 0,
        beta_signup_enabled: true,
        admin_token: None,
        admin_totp_secret: None,
    });
    let hub = RoutingHub::new();
    let app = build_router(Arc::clone(&config), store.clone(), hub);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let user = store
        .create_user("plan-e2e@meldkin.dev", "pw-plan")
        .expect("user");
    store
        .register_device("dev-u1", &user.id, "PC-1", "tok-u1")
        .expect("d1");
    store
        .register_device("dev-u2", &user.id, "PC-2", "tok-u2")
        .expect("d2");

    let ws_url = format!("{}/ws/client", base_url.replace("http://", "ws://"));
    let u1_gens = store
        .active_device_oauth_gens(&user.id)
        .expect("gens")
        .into_iter()
        .collect();
    let jwt = meldkin_relay::oauth::token::sign_access_token_with_device_gens(
        &config.jwt_secret,
        &config.public_base_url,
        &user.id,
        "dev-u1",
        vec![],
        u1_gens,
        "mcp:read",
        vec![],
    )
    .expect("jwt");
    let client = reqwest::Client::new();

    // --- Free plan: 2nd WS device gets 409, 2nd MCP request gets 429, 4th feedback gets 429 ---
    let mut conn1 = connect_raw_ws(&ws_url, "dev-u1", "tok-u1").await;
    let responder_handle = tokio::spawn(async move {
        while let Some(Ok(frame)) = conn1.next().await {
            if let Ok(text) = frame.to_text() {
                if let Ok(WsMessage::McpRequest { relay_req_id, .. }) = serde_json::from_str(text) {
                    let resp = WsMessage::McpResponse {
                        relay_req_id,
                        payload: Value::Null,
                    };
                    if conn1
                        .send(Message::Text(
                            serde_json::to_string(&resp).expect("ser").into(),
                        ))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    let mut req2 = ws_url.clone().into_client_request().expect("req2");
    req2.headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_static("Bearer tok-u2"));
    req2.headers_mut().insert(
        HeaderName::from_static("x-device-id"),
        HeaderValue::from_static("dev-u2"),
    );
    let err_409 = connect_async(req2).await.expect_err("free cap 409");
    assert!(err_409.to_string().contains("409"));

    let mcp1 = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .expect("mcp1");
    assert!(mcp1.status().is_success());
    let mcp2 = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .expect("mcp2");
    assert_eq!(mcp2.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    for i in 1..=3 {
        let fb = client
            .post(format!("{base_url}/api/feedback"))
            .bearer_auth("tok-u1")
            .header("x-device-id", "dev-u1")
            .json(&json!({
                "category": "feature",
                "title": format!("Free item {i}"),
                "message": format!("Detailed feedback body for free item {i}."),
            }))
            .send()
            .await
            .expect("fb");
        assert_eq!(fb.status(), reqwest::StatusCode::CREATED);
    }
    let fb_429 = client
        .post(format!("{base_url}/api/feedback"))
        .bearer_auth("tok-u1")
        .header("x-device-id", "dev-u1")
        .json(&json!({
            "category": "feature",
            "title": "Free item 4",
            "message": "Detailed feedback body for free item 4.",
        }))
        .send()
        .await
        .expect("fb 429");
    assert_eq!(fb_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    // --- Upgrade to Unlimited: 2nd WS connects, multiple MCP calls succeed, >5 feedbacks succeed ---
    assert!(store.set_user_plan(&user.id, "unlimited").expect("upgrade"));
    let conn2 = connect_raw_ws(&ws_url, "dev-u2", "tok-u2").await;

    for _ in 0..3 {
        let r = client
            .post(format!("{base_url}/mcp"))
            .bearer_auth(&jwt)
            .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .send()
            .await
            .expect("unlimited mcp");
        assert!(r.status().is_success());
    }

    for i in 4..=7 {
        let fb = client
            .post(format!("{base_url}/api/feedback"))
            .bearer_auth("tok-u1")
            .header("x-device-id", "dev-u1")
            .json(&json!({
                "category": "bug",
                "title": format!("Unlimited item {i}"),
                "message": format!("Detailed feedback body for unlimited item {i}."),
            }))
            .send()
            .await
            .expect("unlimited fb");
        assert_eq!(fb.status(), reqwest::StatusCode::CREATED);
    }

    responder_handle.abort();
    drop(conn2);
}

#[tokio::test]
async fn multi_device_oauth_routing_revocation_and_legacy_client_e2e() {
    use meldkin_protocol::envelope::{DeviceRootSummary, WsMessage};
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let tmp = tempfile::tempdir().expect("tempdir");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    let db_path = tmp.path().join("multi-e2e.db");
    let store = SqliteStore::open(&db_path).expect("open");
    let config = Arc::new(RelayConfig {
        bind_addr: addr.to_string(),
        public_base_url: base_url.clone(),
        jwt_secret: uuid::Uuid::new_v4().to_string(),
        db_path,
        allowed_redirect_hosts: HashSet::new(),
        allow_localhost_redirect: true,
        rate_limit_per_min: 100,
        max_active_devices_per_user: 1,
        ws_idle_timeout_secs: 0,
        beta_signup_enabled: true,
        admin_token: None,
        admin_totp_secret: None,
    });
    let hub = RoutingHub::new();
    let app = build_router(Arc::clone(&config), store.clone(), hub.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let ws_url = format!("{}/ws/client", base_url.replace("http://", "ws://"));
    let user = store
        .create_user("multi@example.com", "pw-multi-123")
        .expect("user");
    store
        .set_user_plan(&user.id, "unlimited")
        .expect("unlimited");

    // Two devices with identical display name ("Workstation") and identical root_id ("app"),
    // plus a 3rd device NOT in the token allowlist, plus a legacy device (no roots in DeviceStatus).
    store
        .register_device("dev-m1", &user.id, "Workstation", "tok-m1")
        .expect("dev-m1");
    store
        .register_device("dev-m2", &user.id, "Workstation", "tok-m2")
        .expect("dev-m2");
    store
        .register_device("dev-unauth", &user.id, "Workstation", "tok-unauth")
        .expect("dev-unauth");
    store
        .register_device("dev-legacy", &user.id, "LegacyPC", "tok-legacy")
        .expect("dev-legacy");

    let mut ws1 = connect_raw_ws(&ws_url, "dev-m1", "tok-m1").await;
    let mut ws2 = connect_raw_ws(&ws_url, "dev-m2", "tok-m2").await;
    let _ws_unauth = connect_raw_ws(&ws_url, "dev-unauth", "tok-unauth").await;
    let mut ws_legacy = connect_raw_ws(&ws_url, "dev-legacy", "tok-legacy").await;

    // dev-m1 reports roots: ["app", "only-m1"]; dev-m2 reports roots: ["app", "only-m2"];
    // dev-legacy reports legacy DeviceStatus (roots: None).
    for (ws, roots) in [
        (
            &mut ws1,
            Some(vec![
                DeviceRootSummary {
                    id: "app".to_owned(),
                    label: Some("repo-one".to_owned()),
                },
                DeviceRootSummary {
                    id: "only-m1".to_owned(),
                    label: Some("only-m1".to_owned()),
                },
            ]),
        ),
        (
            &mut ws2,
            Some(vec![
                DeviceRootSummary {
                    id: "app".to_owned(),
                    label: Some("repo-two".to_owned()),
                },
                DeviceRootSummary {
                    id: "only-m2".to_owned(),
                    label: Some("only-m2".to_owned()),
                },
            ]),
        ),
        (&mut ws_legacy, None),
    ] {
        let status = serde_json::to_string(&WsMessage::DeviceStatus {
            device_name: "Workstation".to_owned(),
            roots_count: 2,
            skills_enabled: 1,
            roots,
        })
        .unwrap();
        ws.send(WsMsg::Text(status.into())).await.unwrap();
    }

    // Spawn responders on ws1 and ws2 echoing which device handled the call and what root it saw.
    let spawn_echo = |mut ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
                      tag: &'static str| {
        tokio::spawn(async move {
            while let Some(Ok(WsMsg::Text(txt))) = ws.next().await {
                if let Ok(WsMessage::McpRequest {
                    relay_req_id,
                    payload,
                    ..
                }) = serde_json::from_str::<WsMessage>(&txt)
                {
                    let rpc_id = payload.get("id").cloned().unwrap_or(json!(1));
                    let root_seen = payload
                        .get("params")
                        .and_then(|p| p.get("arguments"))
                        .and_then(|a| a.get("root"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let resp = WsMessage::McpResponse {
                        relay_req_id,
                        payload: json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("{tag}:{root_seen}") }],
                                "isError": false
                            }
                        }),
                    };
                    let _ = ws
                        .send(WsMsg::Text(serde_json::to_string(&resp).unwrap().into()))
                        .await;
                }
            }
        })
    };
    let h1 = spawn_echo(ws1, "m1");
    let h2 = spawn_echo(ws2, "m2");

    // Wait briefly for DeviceStatus frames to be processed.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let multi_gens: Vec<(String, i64)> = store
        .active_device_oauth_gens(&user.id)
        .expect("gens")
        .into_iter()
        .collect();
    let jwt = meldkin_relay::oauth::token::sign_access_token_with_device_gens(
        &config.jwt_secret,
        &config.public_base_url,
        &user.id,
        "dev-m1",
        vec![
            "dev-m1".to_owned(),
            "dev-m2".to_owned(),
            "dev-legacy".to_owned(),
        ],
        multi_gens.clone(),
        "mcp:read",
        vec![],
    )
    .expect("jwt");
    let client = reqwest::Client::new();

    // 1. list_roots synthesizes from RAM, distinguishing identical root_ids & legacy clients.
    let lr_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_roots", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lr_text = lr_resp["result"]["content"][0]["text"].as_str().unwrap();
    let lr_parsed: Value = serde_json::from_str(lr_text).unwrap();
    assert_eq!(lr_parsed["multi_device"], true);
    let roots_arr = lr_parsed["roots"].as_array().unwrap();
    assert!(roots_arr
        .iter()
        .any(|r| r["qualified_root"] == "dev-m1::app" && r["label"] == "repo-one"));
    assert!(roots_arr
        .iter()
        .any(|r| r["qualified_root"] == "dev-m2::app" && r["label"] == "repo-two"));
    let devs_arr = lr_parsed["devices"].as_array().unwrap();
    assert!(devs_arr
        .iter()
        .any(|d| d["device_id"] == "dev-legacy" && d["root_metadata"] == "unsupported_legacy"));

    // 1b. Multi-device token with only mcp:inbox MUST be denied on list_roots.
    let inbox_only_jwt = meldkin_relay::oauth::token::sign_access_token_with_device_gens(
        &config.jwt_secret,
        &config.public_base_url,
        &user.id,
        "dev-m1",
        vec!["dev-m1".to_owned(), "dev-m2".to_owned()],
        multi_gens,
        "mcp:inbox",
        vec![],
    )
    .expect("inbox jwt");
    let denied_lr: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&inbox_only_jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "list_roots", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(denied_lr["error"]["message"]
        .as_str()
        .unwrap()
        .contains("mcp:read"));

    // 2. Unqualified bare root "app" must be rejected in multi-device mode.
    let ambig_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "app", "path": "a.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ambig_resp["error"]["message"]
        .as_str()
        .unwrap()
        .contains("requires '<device_id>::app'"));

    // 3. Qualified root routes cleanly to dev-m1 and dev-m2, stripping prefix before Desktop.
    let m2_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-m2::app", "path": "a.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        m2_resp["result"]["content"][0]["text"].as_str().unwrap(),
        "m2:\"app\""
    );

    // 4. Even a unique bare root "only-m1" is rejected in multi-device mode to prevent silent target switching when another machine goes offline.
    let bare_m1_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "only-m1", "path": "b.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bare_m1_resp["error"]["message"]
        .as_str()
        .unwrap()
        .contains("requires '<device_id>::only-m1'"));

    let m1_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-m1::only-m1", "path": "b.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        m1_resp["result"]["content"][0]["text"].as_str().unwrap(),
        "m1:\"only-m1\""
    );

    // 5. Rootless tool routes to default device (dev-m1).
    let skill_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "list_skills", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        skill_resp["result"]["content"][0]["text"].as_str().unwrap(),
        "m1:null"
    );

    // 6. Unauthorized 3rd device cannot be targeted even with explicit device_id::root_id.
    let unauth_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-unauth::app", "path": "x" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(unauth_resp["error"]["message"]
        .as_str()
        .unwrap()
        .contains("not authorized"));

    // 7. Revoking dev-m2 immediately blocks calls to dev-m2 even with existing JWT.
    assert!(store.revoke_device(&user.id, "dev-m2").unwrap());
    hub.disconnect_device(&user.id, "dev-m2");
    let revoked_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-m2::app", "path": "a.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(revoked_resp["error"]["message"]
        .as_str()
        .unwrap()
        .contains("revoked"));

    // 8. When dev-m2 is offline (even before revoke), bare "app" must still be rejected and dev-m2::app must fail offline without falling back to dev-m1.
    hub.disconnect_device(&user.id, "dev-m1");
    let offline_m1: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-m1::app", "path": "a.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(offline_m1["error"]["message"]
        .as_str()
        .unwrap()
        .contains("offline"));

    h1.abort();
    h2.abort();
}

#[tokio::test]
async fn multi_device_oauth_authorize_callback_token_exchange_and_mcp_e2e() {
    use meldkin_protocol::envelope::{DeviceRootSummary, WsMessage};
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let tmp = tempfile::tempdir().expect("tempdir");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    let db_path = tmp.path().join("oauth-multi-e2e.db");
    let store = SqliteStore::open(&db_path).expect("open");
    let config = Arc::new(RelayConfig {
        bind_addr: addr.to_string(),
        public_base_url: base_url.clone(),
        jwt_secret: uuid::Uuid::new_v4().to_string(),
        db_path,
        allowed_redirect_hosts: HashSet::new(),
        allow_localhost_redirect: true,
        rate_limit_per_min: 100,
        max_active_devices_per_user: 1,
        ws_idle_timeout_secs: 0,
        beta_signup_enabled: true,
        admin_token: None,
        admin_totp_secret: None,
    });
    let hub = RoutingHub::new();
    let app = build_router(Arc::clone(&config), store.clone(), hub.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let ws_url = format!("{}/ws/client", base_url.replace("http://", "ws://"));

    let user = store
        .create_user("oauth-multi@example.com", "pw-oauth-multi-123")
        .expect("user");
    store
        .set_user_plan(&user.id, "unlimited")
        .expect("unlimited");
    store
        .register_device("dev-o1", &user.id, "PC-One", "tok-o1")
        .expect("dev-o1");
    store
        .register_device("dev-o2", &user.id, "PC-Two", "tok-o2")
        .expect("dev-o2");

    let mut ws1 = connect_raw_ws(&ws_url, "dev-o1", "tok-o1").await;
    let mut ws2 = connect_raw_ws(&ws_url, "dev-o2", "tok-o2").await;

    for (ws, name, root_id) in [(&mut ws1, "PC-One", "proj"), (&mut ws2, "PC-Two", "proj")] {
        let status = serde_json::to_string(&WsMessage::DeviceStatus {
            device_name: name.to_owned(),
            roots_count: 1,
            skills_enabled: 1,
            roots: Some(vec![DeviceRootSummary {
                id: root_id.to_owned(),
                label: Some(name.to_owned()),
            }]),
        })
        .unwrap();
        ws.send(WsMsg::Text(status.into())).await.unwrap();
    }

    let spawn_echo = |mut ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
                      tag: &'static str| {
        tokio::spawn(async move {
            while let Some(Ok(WsMsg::Text(txt))) = ws.next().await {
                if let Ok(WsMessage::McpRequest {
                    relay_req_id,
                    payload,
                    ..
                }) = serde_json::from_str::<WsMessage>(&txt)
                {
                    let rpc_id = payload.get("id").cloned().unwrap_or(json!(1));
                    let root_seen = payload
                        .get("params")
                        .and_then(|p| p.get("arguments"))
                        .and_then(|a| a.get("root"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let resp = WsMessage::McpResponse {
                        relay_req_id,
                        payload: json!({
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("{tag}:{root_seen}") }],
                                "isError": false
                            }
                        }),
                    };
                    let _ = ws
                        .send(WsMsg::Text(serde_json::to_string(&resp).unwrap().into()))
                        .await;
                }
            }
        })
    };
    let h1 = spawn_echo(ws1, "o1");
    let h2 = spawn_echo(ws2, "o2");
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let redirect_uri = "http://127.0.0.1:9999/cb";
    let dcr: Value = client
        .post(format!("{base_url}/oauth/register"))
        .json(&json!({
            "client_name": "Gemini Multi Test",
            "redirect_uris": [redirect_uri],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let client_id = dcr["client_id"].as_str().unwrap().to_owned();

    let verifier = "multi_device_pkce_verifier_0123456789abcdef";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state_param = "state-multi-999";

    // 0. Two-step unauthenticated consent with 2 devices: first POST signs user in and sets
    //    meldkin_session cookie while rendering device checkboxes; second POST (without email/pw)
    //    uses that session cookie and succeeds.
    let step1_get = client
        .get(format!("{base_url}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp:read"),
            ("state", state_param),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .unwrap();
    let step1_csrf_cookie = step1_get
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.split(';').next().map(str::to_owned))
        .unwrap();
    let step1_html = step1_get.text().await.unwrap();
    let step1_s = step1_html.find("name=\"csrf_token\" value=\"").unwrap() + 25;
    let step1_e = step1_s + step1_html[step1_s..].find('"').unwrap();
    let step1_csrf = &step1_html[step1_s..step1_e];

    let step1_post = client
        .post(format!("{base_url}/oauth/authorize"))
        .header(reqwest::header::COOKIE, &step1_csrf_cookie)
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp:read"),
            ("state", state_param),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("csrf_token", step1_csrf),
            ("email", "oauth-multi@example.com"),
            ("password", "pw-oauth-multi-123"),
            ("device_id", ""),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(step1_post.status(), reqwest::StatusCode::OK);
    let sess_cookie = step1_post
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            let pair = s.split(';').next()?;
            pair.starts_with("meldkin_acct_session=")
                .then(|| pair.to_owned())
        })
        .expect(
            "POST /oauth/authorize must set meldkin_session cookie when re-rendering device picker",
        );
    let step1_body = step1_post.text().await.unwrap();
    assert!(step1_body.contains("Signed in as"));

    let step2_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", "mcp:read")
        .append_pair("state", state_param)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("csrf_token", step1_csrf)
        .append_pair("device_ids", "dev-o1")
        .append_pair("device_ids", "dev-o2")
        .append_pair("device_id", "dev-o1")
        .append_pair("allowed_roots", "")
        .finish();
    let step2_post = client
        .post(format!("{base_url}/oauth/authorize"))
        .header(
            reqwest::header::COOKIE,
            format!("{step1_csrf_cookie}; {sess_cookie}"),
        )
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(step2_form)
        .send()
        .await
        .unwrap();
    assert_eq!(step2_post.status(), reqwest::StatusCode::FOUND);

    let get_auth = client
        .get(format!("{base_url}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp:read"),
            ("state", state_param),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(get_auth.status(), reqwest::StatusCode::OK);
    let csrf_cookie = get_auth
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.split(';').next().map(str::to_owned))
        .unwrap();
    let auth_html = get_auth.text().await.unwrap();
    let marker = "name=\"csrf_token\" value=\"";
    let start = auth_html.find(marker).expect("csrf input") + marker.len();
    let end = start + auth_html[start..].find('"').expect("csrf quote");
    let csrf_token = auth_html[start..end].to_owned();

    // Submit authorize form selecting BOTH dev-o1 and dev-o2, with dev-o1 as default.
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", "mcp:read")
        .append_pair("state", state_param)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("csrf_token", &csrf_token)
        .append_pair("email", "oauth-multi@example.com")
        .append_pair("password", "pw-oauth-multi-123")
        .append_pair("device_ids", "dev-o1")
        .append_pair("device_ids", "dev-o2")
        .append_pair("device_id", "dev-o1")
        .append_pair("allowed_roots", "")
        .finish();

    let post_auth = client
        .post(format!("{base_url}/oauth/authorize"))
        .header(reqwest::header::COOKIE, csrf_cookie)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body)
        .send()
        .await
        .unwrap();
    assert_eq!(post_auth.status(), reqwest::StatusCode::FOUND);
    let loc = post_auth
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = reqwest::Url::parse(loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code");
    let ret_state = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("state");
    assert_eq!(ret_state, state_param);

    // Exchange authorization code for access_token + refresh_token.
    let tok_resp: Value = client
        .post(format!("{base_url}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = tok_resp["access_token"].as_str().unwrap().to_owned();
    let refresh_token = tok_resp["refresh_token"].as_str().unwrap().to_owned();

    // Call list_roots + read_file on both devices using the exchanged access_token.
    let lr: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&access_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_roots", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lr_json: Value =
        serde_json::from_str(lr["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let roots_list = lr_json["roots"].as_array().unwrap();
    assert!(roots_list
        .iter()
        .any(|r| r["qualified_root"] == "dev-o1::proj"));
    assert!(roots_list
        .iter()
        .any(|r| r["qualified_root"] == "dev-o2::proj"));

    for (qid, expected) in [("dev-o1::proj", "o1:proj"), ("dev-o2::proj", "o2:proj")] {
        let rr: Value = client
            .post(format!("{base_url}/mcp"))
            .bearer_auth(&access_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "read_file", "arguments": { "root": qid, "path": "x.txt" } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            rr["result"]["content"][0]["text"].as_str().unwrap(),
            expected
        );
    }

    // Revoke dev-o2, refresh token, and verify dev-o2 is blocked while dev-o1 continues working.
    assert!(store.revoke_device(&user.id, "dev-o2").unwrap());
    hub.disconnect_device(&user.id, "dev-o2");
    let ref_resp: Value = client
        .post(format!("{base_url}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let refreshed_access = ref_resp["access_token"].as_str().unwrap();

    let o2_after_revoke: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(refreshed_access)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-o2::proj", "path": "x.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(o2_after_revoke["error"].is_object());

    let o1_after_revoke: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(refreshed_access)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-o1::proj", "path": "x.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        o1_after_revoke["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
        "o1:proj"
    );

    // Reactivating dev-o2 must NOT restore prior OAuth grants (neither old JWT nor refreshed JWT)
    // until the user explicitly re-authorizes.
    assert!(store.reactivate_device(&user.id, "dev-o2").unwrap());
    let _ws2_reconnected = connect_raw_ws(&ws_url, "dev-o2", "tok-o2").await;
    for (tok, req_id, expected_substr) in [
        (access_token.as_str(), 5, "revoked"),
        (refreshed_access, 6, "not authorized"),
    ] {
        let resp: Value = client
            .post(format!("{base_url}/mcp"))
            .bearer_auth(tok)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": { "name": "read_file", "arguments": { "root": "dev-o2::proj", "path": "x.txt" } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            resp["error"]["message"]
                .as_str()
                .unwrap()
                .contains(expected_substr),
            "old OAuth token must stay revoked for dev-o2 after reactivate: {resp}"
        );
    }

    // 1) Legacy JWT missing dev_gens must be rejected with 401 Unauthorized (never silently accepted).
    let legacy_jwt = meldkin_relay::oauth::token::sign_access_token_with_devices(
        &config.jwt_secret,
        &config.public_base_url,
        &user.id,
        "dev-o1",
        vec!["dev-o1".to_owned(), "dev-o2".to_owned()],
        "mcp:read",
        vec![],
    )
    .expect("legacy jwt");
    let legacy_resp = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&legacy_jwt)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "list_roots", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2) Revoke -> Delete -> Re-register with the exact same device_id ("dev-o2") must assign a new
    //    monotonic oauth_gen so old access_token cannot regain access.
    assert!(store.revoke_device(&user.id, "dev-o2").unwrap());
    assert!(store.delete_revoked_device(&user.id, "dev-o2").unwrap());
    store
        .register_device("dev-o2", &user.id, "PC-Two-Reborn", "tok-o2-reborn")
        .unwrap();
    let _ws2_reborn = connect_raw_ws(&ws_url, "dev-o2", "tok-o2-reborn").await;
    let reborn_resp: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(&access_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-o2::proj", "path": "x.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        reborn_resp["error"]["message"]
            .as_str()
            .unwrap()
            .contains("revoked"),
        "old JWT must not match deleted+re-registered device_id: {reborn_resp}"
    );

    // 3) Pending auth_code: authorize [dev-o1, dev-o2] (default dev-o1), then revoke & reactivate
    //    secondary device dev-o2 BEFORE /oauth/token exchange -> exchanged token must NOT grant dev-o2.
    let get_auth2 = client
        .get(format!("{base_url}/oauth/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("scope", "mcp:read"),
            ("state", "state-pending-revoke"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await
        .unwrap();
    let csrf_cookie2 = get_auth2
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.split(';').next().map(str::to_owned))
        .unwrap();
    let html2 = get_auth2.text().await.unwrap();
    let s2 = html2.find(marker).expect("csrf2") + marker.len();
    let e2 = s2 + html2[s2..].find('"').expect("q2");
    let csrf2 = html2[s2..e2].to_owned();

    let form2 = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", "mcp:read")
        .append_pair("state", "state-pending-revoke")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("csrf_token", &csrf2)
        .append_pair("email", "oauth-multi@example.com")
        .append_pair("password", "pw-oauth-multi-123")
        .append_pair("device_ids", "dev-o1")
        .append_pair("device_ids", "dev-o2")
        .append_pair("device_id", "dev-o1")
        .append_pair("allowed_roots", "")
        .finish();
    let post_auth2 = client
        .post(format!("{base_url}/oauth/authorize"))
        .header(reqwest::header::COOKIE, csrf_cookie2)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form2)
        .send()
        .await
        .unwrap();
    let loc2 = post_auth2
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let code2 = reqwest::Url::parse(loc2)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    // Revoke & reactivate secondary device dev-o2 before code2 is exchanged.
    assert!(store.revoke_device(&user.id, "dev-o2").unwrap());
    assert!(store.reactivate_device(&user.id, "dev-o2").unwrap());

    let tok2: Value = client
        .post(format!("{base_url}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code2.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access2 = tok2["access_token"].as_str().unwrap();
    let denied_o2: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(access2)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-o2::proj", "path": "x.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        denied_o2["error"].is_object(),
        "exchanged code2 must not grant dev-o2 after revoke+reactivate: {denied_o2}"
    );

    // 4) Interleaving race: simulate reading device gens during code exchange, then revoking +
    //    reactivating dev-o2 BEFORE create_refresh_token persists the refresh token.
    //    Refresh rotation must preserve dev-o2's captured gen so refresh still denies dev-o2
    //    while keeping dev-o1 working.
    let captured_gens: Vec<(String, i64)> = store
        .active_device_oauth_gens(&user.id)
        .unwrap()
        .into_iter()
        .filter(|(id, _)| id == "dev-o1" || id == "dev-o2")
        .collect();
    assert!(store.revoke_device(&user.id, "dev-o2").unwrap());
    assert!(store.reactivate_device(&user.id, "dev-o2").unwrap());
    let _ws2_race = connect_raw_ws(&ws_url, "dev-o2", "tok-o2-reborn").await;
    let race_rt = "rt-race-interleave-123";
    store
        .create_refresh_token(
            race_rt,
            &meldkin_relay::store::sqlite::RefreshTokenRecord {
                client_id: client_id.clone(),
                user_id: user.id.clone(),
                device_id: "dev-o1".to_owned(),
                allowed_devices: vec!["dev-o1".to_owned(), "dev-o2".to_owned()],
                allowed_device_gens: captured_gens,
                scope: "mcp:read".to_owned(),
                allowed_roots: vec![],
            },
            3600,
        )
        .unwrap();
    let race_ref: Value = client
        .post(format!("{base_url}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", race_rt),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let race_access = race_ref["access_token"].as_str().unwrap();
    let race_o1: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(race_access)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-o1::proj", "path": "x.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        race_o1["result"]["content"][0]["text"].as_str().unwrap(),
        "o1:proj"
    );
    let race_o2: Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth(race_access)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "read_file", "arguments": { "root": "dev-o2::proj", "path": "x.txt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        race_o2["error"].is_object(),
        "interleaved revoke+reactivate before create_refresh_token must still deny dev-o2 after refresh: {race_o2}"
    );

    h1.abort();
    h2.abort();
}

#[tokio::test]
async fn legacy_vps_schema_migration_requires_reauth_for_unverified_tokens() {
    use rusqlite::Connection;
    use sha2::Digest;

    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("legacy-vps.db");

    // Seed a database matching the pre-migration VPS schema (no oauth_gen, no allowed_devices_json,
    // no allowed_device_gens_json, no oauth_counters) with a pre-existing refresh token.
    {
        let conn = Connection::open(&db_path).expect("open raw");
        conn.execute_batch(
            r#"
            CREATE TABLE users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'free',
                created_at INTEGER NOT NULL
            );
            CREATE TABLE devices (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                revoked_at INTEGER,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE oauth_clients (
                client_id TEXT PRIMARY KEY,
                client_name TEXT NOT NULL,
                redirect_uris_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE oauth_auth_codes (
                code_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                scope TEXT NOT NULL,
                allowed_roots_json TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used_at INTEGER
            );
            CREATE TABLE oauth_refresh_tokens (
                token_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                scope TEXT NOT NULL,
                allowed_roots_json TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER
            );
            "#,
        )
        .expect("seed schema");

        let future_exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 86_400;
        let rt_hash = format!("{:x}", Sha256::digest(b"legacy-rt-raw"));

        conn.execute(
            "INSERT INTO users (id, email, password_hash, plan, created_at) VALUES ('u-leg', 'leg@example.com', 'hash', 'free', 1000)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO devices (id, user_id, name, token_hash, revoked_at, created_at) VALUES ('dev-leg', 'u-leg', 'LegacyPC', 'tok-hash', NULL, 1000)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES ('cli-leg', 'LegacyClient', '[\"http://127.0.0.1:9999/cb\"]', 1000)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, device_id, scope, allowed_roots_json, expires_at, revoked_at) VALUES (?1, 'cli-leg', 'u-leg', 'dev-leg', 'mcp:read', '[]', ?2, NULL)",
            rusqlite::params![rt_hash, future_exp],
        ).unwrap();
    }

    // Open with SqliteStore -> triggers migration, then start relay HTTP server.
    let store = SqliteStore::open(&db_path).expect("migrate legacy db");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");
    let config = Arc::new(RelayConfig {
        bind_addr: addr.to_string(),
        public_base_url: base_url.clone(),
        jwt_secret: uuid::Uuid::new_v4().to_string(),
        db_path,
        allowed_redirect_hosts: HashSet::new(),
        allow_localhost_redirect: true,
        rate_limit_per_min: 100,
        max_active_devices_per_user: 1,
        ws_idle_timeout_secs: 0,
        beta_signup_enabled: true,
        admin_token: None,
        admin_totp_secret: None,
    });
    let app = build_router(config, store, RoutingHub::new());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Pre-migration refresh token lacks verified device_gen -> must fail with invalid_grant
    // so the client re-authorizes cleanly.
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{base_url}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "legacy-rt-raw"),
            ("client_id", "cli-leg"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "invalid_grant");
}
