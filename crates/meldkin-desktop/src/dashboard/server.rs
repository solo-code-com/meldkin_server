//! Embedded Axum local dashboard bound strictly to `127.0.0.1`.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Request, State};
use axum::http::header::{CONTENT_TYPE, HOST};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use rand::RngCore;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::config::{ConfigError, ConfigUpdate, StateStore, DEFAULT_MCP_ENDPOINT};
use crate::relay_client::{KillSwitch, RelayConnectionState};

/// Default local dashboard port (`127.0.0.1:18099`).
pub const DEFAULT_DASHBOARD_PORT: u16 = 18099;
const TOKEN_HEADER: &str = "x-dashboard-token";
const TOKEN_PLACEHOLDER: &str = "__MELDKIN_DASHBOARD_TOKEN__";
const MAX_AUDIT_LINES: usize = 100;

#[derive(RustEmbed)]
#[folder = "src/dashboard/assets"]
struct DashboardAssets;

/// Resolves dashboard port from `MELDKIN_DASHBOARD_PORT`, defaulting to `18099`.
pub fn resolve_dashboard_port() -> u16 {
    std::env::var("MELDKIN_DASHBOARD_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_DASHBOARD_PORT)
}

/// Generates a random 256-bit hex token for `x-dashboard-token` authentication.
pub fn generate_dashboard_token() -> String {
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Shared state passed to all dashboard handlers and middleware.
#[derive(Clone)]
pub struct DashboardState {
    pub store: Arc<StateStore>,
    pub kill_switch: KillSwitch,
    pub relay_state_rx: watch::Receiver<RelayConnectionState>,
    pub port: u16,
    pub token: String,
}

impl DashboardState {
    pub fn new(
        store: Arc<StateStore>,
        kill_switch: KillSwitch,
        relay_state_rx: watch::Receiver<RelayConnectionState>,
        port: u16,
    ) -> Self {
        Self {
            store,
            kill_switch,
            relay_state_rx,
            port,
            token: generate_dashboard_token(),
        }
    }
}

/// Builds the Axum router with Host-header DNS rebinding protection and token auth.
pub fn build_router(state: DashboardState) -> Router {
    let api_routes = Router::new()
        .route("/status", get(get_status))
        .route("/kill-switch", post(post_kill_switch))
        .route("/config", get(get_config).post(post_config))
        .route("/roots", get(get_roots).post(post_roots))
        .route("/roots/{id}", delete(delete_root))
        .route("/skills", get(get_skills))
        .route("/skills/toggle", post(post_toggle_skill))
        .route("/modules", get(get_modules))
        .route("/audit", get(get_audit))
        .route("/inbox", get(get_inbox))
        .route("/inbox/{name}", get(get_inbox_item))
        .layer(middleware::from_fn_with_state(state.clone(), token_guard));

    Router::new()
        .route("/", get(serve_index))
        .route("/assets/styles.css", get(serve_css))
        .route("/assets/app.js", get(serve_js))
        .nest("/api", api_routes)
        .layer(middleware::from_fn_with_state(state.clone(), host_guard))
        .with_state(state)
}

/// Binds to `127.0.0.1:<port>` and serves the dashboard until `shutdown_rx` becomes `true`.
pub async fn serve(
    state: DashboardState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, state.port));
    let listener = TcpListener::bind(addr).await?;
    let router = build_router(state);

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
}

fn is_allowed_host(host: &str, port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{port}")
        || lower == format!("localhost:{port}")
        || lower == format!("[::1]:{port}")
}

async fn host_guard(State(state): State<DashboardState>, req: Request, next: Next) -> Response {
    let host_ok = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| is_allowed_host(h, state.port));

    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "forbidden Host header" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn token_guard(State(state): State<DashboardState>, req: Request, next: Next) -> Response {
    let provided = req
        .headers()
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let expected = state.token.as_bytes();
    let authorized =
        provided.len() == expected.len() && bool::from(provided.as_bytes().ct_eq(expected));

    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid or missing x-dashboard-token" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn serve_index(State(state): State<DashboardState>) -> Response {
    let Some(file) = DashboardAssets::get("index.html") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let html = String::from_utf8_lossy(&file.data).replace(TOKEN_PLACEHOLDER, &state.token);
    Html(html).into_response()
}

async fn serve_css() -> Response {
    serve_embedded_asset("styles.css", "text/css; charset=utf-8")
}

async fn serve_js() -> Response {
    serve_embedded_asset("app.js", "application/javascript; charset=utf-8")
}

fn serve_embedded_asset(name: &str, content_type: &'static str) -> Response {
    let Some(file) = DashboardAssets::get(name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

#[derive(Serialize)]
struct StatusResponse {
    connection_state: RelayConnectionState,
    killed: bool,
    endpoint_url: &'static str,
    roots_count: u32,
    skills_enabled: u32,
}

async fn get_status(State(state): State<DashboardState>) -> Json<StatusResponse> {
    let connection_state = *state.relay_state_rx.borrow();
    let (roots_count, skills_enabled) = state.store.tool_context().roots_and_skills_counts();
    Json(StatusResponse {
        connection_state,
        killed: state.kill_switch.is_killed(),
        endpoint_url: DEFAULT_MCP_ENDPOINT,
        roots_count,
        skills_enabled,
    })
}

#[derive(Deserialize)]
struct KillSwitchBody {
    killed: bool,
}

async fn post_kill_switch(
    State(state): State<DashboardState>,
    Json(body): Json<KillSwitchBody>,
) -> Json<Value> {
    state.kill_switch.set_killed(body.killed);
    Json(json!({ "killed": body.killed }))
}

async fn get_config(State(state): State<DashboardState>) -> Json<Value> {
    Json(json!(state.store.config_view()))
}

async fn post_config(
    State(state): State<DashboardState>,
    Json(update): Json<ConfigUpdate>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let view = state
        .store
        .update_config(update)
        .map_err(config_err_to_http)?;
    Ok(Json(json!(view)))
}

#[derive(Serialize)]
struct RootDto {
    id: String,
    path: String,
}

async fn get_roots(State(state): State<DashboardState>) -> Json<Value> {
    let roots: Vec<RootDto> = state
        .store
        .list_roots()
        .into_iter()
        .map(|r| RootDto {
            id: r.id,
            path: r.path.to_string_lossy().into_owned(),
        })
        .collect();
    Json(json!({ "roots": roots }))
}

#[derive(Deserialize)]
struct AddRootBody {
    id: String,
    path: PathBuf,
}

async fn post_roots(
    State(state): State<DashboardState>,
    Json(body): Json<AddRootBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let roots = state
        .store
        .add_root(body.id, body.path)
        .map_err(config_err_to_http)?;
    let dtos: Vec<RootDto> = roots
        .into_iter()
        .map(|r| RootDto {
            id: r.id,
            path: r.path.to_string_lossy().into_owned(),
        })
        .collect();
    Ok(Json(json!({ "roots": dtos })))
}

async fn delete_root(
    State(state): State<DashboardState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let roots = state.store.remove_root(&id).map_err(config_err_to_http)?;
    let dtos: Vec<RootDto> = roots
        .into_iter()
        .map(|r| RootDto {
            id: r.id,
            path: r.path.to_string_lossy().into_owned(),
        })
        .collect();
    Ok(Json(json!({ "roots": dtos })))
}

#[derive(Serialize)]
struct SkillDto {
    id: String,
    name: String,
    category: Option<String>,
    tier: meldkin_protocol::skill::SkillTier,
    references_count: usize,
    enabled: bool,
}

async fn get_skills(State(state): State<DashboardState>) -> Json<Value> {
    let skills = state.store.tool_context().skills_snapshot();
    let dtos: Vec<SkillDto> = skills
        .iter()
        .map(|s| SkillDto {
            id: s.manifest.id.clone(),
            name: s.manifest.name.clone(),
            category: s.manifest.category.clone(),
            tier: s.manifest.tier,
            references_count: s.available_resources.len(),
            enabled: s.enabled,
        })
        .collect();
    Json(json!({ "skills": dtos }))
}

#[derive(Deserialize)]
struct ToggleSkillBody {
    skill_id: String,
    enabled: bool,
}

async fn post_toggle_skill(
    State(state): State<DashboardState>,
    Json(body): Json<ToggleSkillBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let updated = state
        .store
        .toggle_skill(&body.skill_id, body.enabled)
        .map_err(config_err_to_http)?;
    let dtos: Vec<SkillDto> = updated
        .into_iter()
        .map(|s| SkillDto {
            id: s.manifest.id,
            name: s.manifest.name,
            category: s.manifest.category,
            tier: s.manifest.tier,
            references_count: s.available_resources.len(),
            enabled: s.enabled,
        })
        .collect();
    Ok(Json(json!({ "skills": dtos })))
}

#[derive(Serialize)]
struct ModuleDto {
    id: &'static str,
    name: &'static str,
    status: &'static str,
    tier: &'static str,
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    skills_enabled: Option<u32>,
}

async fn get_modules(State(state): State<DashboardState>) -> Json<Value> {
    let (_, skills_enabled) = state.store.tool_context().roots_and_skills_counts();
    let modules = vec![
        ModuleDto {
            id: "workspace-core",
            name: "Workspace & Git Tools",
            status: "active",
            tier: "free",
            description: "9 read-only workspace/git tools + isolated inbox/ task spec writer."
                .to_owned(),
            skills_enabled: None,
        },
        ModuleDto {
            id: "local-skills",
            name: "Local Skill Catalog",
            status: "active",
            tier: "free",
            description: format!(
                "SKILL.md frontmatter & references/ discovery ({skills_enabled} enabled)."
            ),
            skills_enabled: Some(skills_enabled),
        },
        ModuleDto {
            id: "project-memory",
            name: "Project Memory & Context Packer",
            status: "coming_soon",
            tier: "pro",
            description:
                "Cross-AI auto-compacted project state shared across Gemini, Claude, and ChatGPT."
                    .to_owned(),
            skills_enabled: None,
        },
        ModuleDto {
            id: "safe-db-explorer",
            name: "Safe DB Explorer",
            status: "coming_soon",
            tier: "pro",
            description: "Read-only SQLite/Postgres inspection with automatic PII masking."
                .to_owned(),
            skills_enabled: None,
        },
    ];
    Json(json!({ "modules": modules }))
}

async fn get_audit(State(state): State<DashboardState>) -> Json<Value> {
    let path = state.store.paths().audit_log_path();
    let Ok(raw) = fs::read_to_string(path) else {
        return Json(json!({ "entries": [] }));
    };
    let mut entries: Vec<Value> = raw
        .lines()
        .rev()
        .take(MAX_AUDIT_LINES)
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect();
    entries.reverse();
    Json(json!({ "entries": entries }))
}

async fn get_inbox(State(state): State<DashboardState>) -> Json<Value> {
    let inbox_dir = state.store.paths().inbox_dir();
    let Ok(entries) = fs::read_dir(&inbox_dir) else {
        return Json(json!({ "files": [] }));
    };
    let mut files: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let ft = entry.file_type().ok()?;
            if ft.is_symlink() || !ft.is_file() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_valid_inbox_filename(&name) {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    files.sort();
    files.reverse();
    Json(json!({ "files": files }))
}

async fn get_inbox_item(
    State(state): State<DashboardState>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !is_valid_inbox_filename(&name) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid inbox filename" })),
        ));
    }

    let inbox_dir = state.store.paths().inbox_dir();
    let canonical_dir = fs::canonicalize(&inbox_dir).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "inbox directory not found" })),
        )
    })?;
    let target = canonical_dir.join(&name);
    let canonical_target = fs::canonicalize(&target).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "inbox file not found" })),
        )
    })?;
    if !canonical_target.starts_with(&canonical_dir) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "path escapes inbox directory" })),
        ));
    }

    let content = fs::read_to_string(&canonical_target).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed to read inbox file: {err}") })),
        )
    })?;
    Ok(Json(json!({ "name": name, "content": content })))
}

fn is_valid_inbox_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && name.ends_with(".md")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn config_err_to_http(err: ConfigError) -> (StatusCode, Json<Value>) {
    let status = match &err {
        ConfigError::Invalid(_) | ConfigError::PathGuard(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::AppPaths;
    use axum::body::{to_bytes, Body};
    use axum::http::Method;
    use tower::ServiceExt;

    fn make_test_state(dir: &std::path::Path) -> DashboardState {
        let paths = AppPaths::from_data_dir(dir.join("data"));
        let store = StateStore::load_or_init(paths).expect("store");
        let kill_switch = KillSwitch::new(false);
        let (_tx, rx) = watch::channel(RelayConnectionState::Unconfigured);
        DashboardState::new(store, kill_switch, rx, DEFAULT_DASHBOARD_PORT)
    }

    #[tokio::test]
    async fn host_guard_blocks_dns_rebinding_and_allows_localhost() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let evil_req = Request::builder()
            .uri("/")
            .header(HOST, "evil.example:18099")
            .body(Body::empty())
            .expect("req");
        let evil_resp = app.clone().oneshot(evil_req).await.expect("resp");
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

        let ok_req = Request::builder()
            .uri("/")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        let ok_resp = app.oneshot(ok_req).await.expect("resp");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let bytes = to_bytes(ok_resp.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let html = String::from_utf8(bytes.to_vec()).expect("utf8");
        assert!(html.contains(&state.token));
    }

    #[tokio::test]
    async fn api_requires_constant_time_dashboard_token() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let no_token = Request::builder()
            .uri("/api/status")
            .header(HOST, "localhost:18099")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(no_token).await.expect("resp").status(),
            StatusCode::UNAUTHORIZED
        );

        let wrong_token = Request::builder()
            .uri("/api/status")
            .header(HOST, "localhost:18099")
            .header(TOKEN_HEADER, "wrong-token")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone()
                .oneshot(wrong_token)
                .await
                .expect("resp")
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let ok_req = Request::builder()
            .uri("/api/status")
            .header(HOST, "localhost:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.oneshot(ok_req).await.expect("resp").status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn config_api_redacts_token_and_inbox_blocks_traversal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        // Set token via POST /api/config.
        let post_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let post_resp = app.clone().oneshot(post_req).await.expect("resp");
        assert_eq!(post_resp.status(), StatusCode::OK);

        // GET /api/config must not expose raw token.
        let get_req = Request::builder()
            .uri("/api/config")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let get_resp = app.clone().oneshot(get_req).await.expect("resp");
        let body = to_bytes(get_resp.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let raw = String::from_utf8(body.to_vec()).expect("utf8");
        assert!(!raw.contains("tok_abc_4321"));
        assert!(raw.contains("...4321"));

        // Write valid inbox file and verify read + traversal rejection.
        fs::write(
            state.store.paths().inbox_dir().join("task-1.md"),
            "# Task 1\n",
        )
        .expect("write inbox");

        let bad_inbox = Request::builder()
            .uri("/api/inbox/..%2Fconfig.json")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(bad_inbox).await.expect("resp").status(),
            StatusCode::BAD_REQUEST
        );

        let good_inbox = Request::builder()
            .uri("/api/inbox/task-1.md")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.oneshot(good_inbox).await.expect("resp").status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn modules_api_returns_four_modules_with_dynamic_skills_count() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let catalog = tmp.path().join("skills");
        let skill_dir = catalog.join("demo-mod-skill");
        fs::create_dir_all(&skill_dir).expect("skill_dir");
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: Demo\ndescription: Test\n---\n\nBody.\n",
        )
        .expect("SKILL.md");

        let state = make_test_state(tmp.path());
        state
            .store
            .update_config(ConfigUpdate {
                skill_catalog_dirs: Some(vec![catalog]),
                ..Default::default()
            })
            .expect("set catalog");
        state
            .store
            .toggle_skill("demo-mod-skill", true)
            .expect("enable skill");

        let app = build_router(state.clone());
        let req = Request::builder()
            .uri("/api/modules")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let resp = app.oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("body");
        let val: Value = serde_json::from_slice(&bytes).expect("json");
        let modules = val["modules"].as_array().expect("modules array");
        assert_eq!(modules.len(), 4);
        assert_eq!(modules[0]["id"], "workspace-core");
        assert_eq!(modules[0]["status"], "active");
        assert_eq!(modules[1]["id"], "local-skills");
        assert_eq!(modules[1]["skills_enabled"], 1);
        assert_eq!(modules[2]["status"], "coming_soon");
        assert_eq!(modules[3]["tier"], "pro");
    }
}
