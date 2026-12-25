//! Local MCP tool implementations and dispatcher.

pub mod fs_tools;
pub mod git_tool;
pub mod inbox_tool;
pub mod search_tools;
pub mod skill_tools;

use thiserror::Error;

use crate::paths::PathError;
use crate::security::path_guard::PathGuardError;

/// Errors returned by individual tool implementations.
#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error("scope denied: {0}")]
    ScopeDenied(String),
    #[error(transparent)]
    PathGuard(#[from] PathGuardError),
    #[error(transparent)]
    AppPath(#[from] PathError),
    #[error("tool execution cancelled due to timeout")]
    Cancelled,
    #[error("command execution failed: {0}")]
    CommandFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
