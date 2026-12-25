//! Local MCP tool implementations and dispatcher.

pub mod fs_tools;
pub mod search_tools;

use thiserror::Error;

use crate::security::path_guard::PathGuardError;

/// Errors returned by individual tool implementations.
#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error(transparent)]
    PathGuard(#[from] PathGuardError),
    #[error("tool execution cancelled due to timeout")]
    Cancelled,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
