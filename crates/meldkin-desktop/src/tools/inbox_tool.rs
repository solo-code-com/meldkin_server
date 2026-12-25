//! Isolated `submit_task_spec` tool writing markdown specs into `DATA_DIR/inbox/`.

use std::time::{SystemTime, UNIX_EPOCH};

use meldkin_protocol::envelope::SCOPE_INBOX;
use serde_json::{json, Value};

use crate::paths::AppPaths;
use crate::security::atomic_io::write_file_atomic;
use crate::security::path_guard::PathGuard;
use crate::tools::ToolError;

pub fn scope_allows(granted_scope: &str, required: &str) -> bool {
    granted_scope
        .split_whitespace()
        .any(|token| token == required)
}

fn slugify_title(title: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 60 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "task".to_owned()
    } else {
        trimmed
    }
}

pub fn submit_task_spec(
    paths: &AppPaths,
    guard: Option<&PathGuard>,
    granted_scope: &str,
    title: &str,
    root: Option<&str>,
    body: &str,
    allowed_roots: Option<&[String]>,
) -> Result<Value, ToolError> {
    if !scope_allows(granted_scope, SCOPE_INBOX) {
        return Err(ToolError::ScopeDenied(format!(
            "missing required scope '{SCOPE_INBOX}'"
        )));
    }

    let clean_title = title.trim();
    if clean_title.is_empty() || clean_title.len() > 200 {
        return Err(ToolError::InvalidParams(
            "title must be between 1 and 200 characters".to_owned(),
        ));
    }
    if body.trim().is_empty() {
        return Err(ToolError::InvalidParams(
            "body must not be empty".to_owned(),
        ));
    }

    if let (Some(root_id), Some(path_guard)) = (root, guard) {
        path_guard.resolve_root(root_id, allowed_roots)?;
    }

    paths.ensure_dirs()?;

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let slug = slugify_title(clean_title);
    let filename = format!("{ts_ms}-{slug}.md");
    let dest = paths.inbox_dir().join(&filename);

    let root_line = root
        .map(|r| format!("- **Target root:** `{r}`\n"))
        .unwrap_or_default();
    let markdown = format!(
        "# {clean_title}\n\n- **Submitted at (ms):** {ts_ms}\n{root_line}\n---\n\n{body}\n"
    );

    write_file_atomic(&dest, markdown.as_bytes())?;

    Ok(json!({
        "status": "saved",
        "file": filename,
        "path": dest.to_string_lossy(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meldkin_protocol::envelope::SCOPE_READ;
    use std::fs;

    #[test]
    fn writes_sanitized_markdown_to_inbox() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(dir.path());

        let res = submit_task_spec(
            &paths,
            None,
            &format!("{SCOPE_READ} {SCOPE_INBOX}"),
            "../../Fix Auth & Login!",
            Some("repo-a"),
            "Implement PKCE S256 check.",
            None,
        )
        .expect("submit task spec");

        let file = res["file"].as_str().expect("file");
        assert!(file.ends_with("-fix-auth-login.md"));
        assert!(!file.contains(".."));
        assert!(!file.contains('/'));

        let saved_path = paths.inbox_dir().join(file);
        let content = fs::read_to_string(saved_path).expect("read saved");
        assert!(content.contains("# ../../Fix Auth & Login!"));
        assert!(content.contains("Implement PKCE S256 check."));
    }

    #[test]
    fn rejects_without_inbox_scope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(dir.path());

        let err = submit_task_spec(
            &paths,
            None,
            SCOPE_READ,
            "Build feature",
            None,
            "Details here.",
            None,
        )
        .expect_err("must reject missing scope");
        assert!(matches!(err, ToolError::ScopeDenied(_)));
    }
}
