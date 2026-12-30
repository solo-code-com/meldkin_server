//! Environment configuration for `meldkin-relay`.

use std::collections::HashSet;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// Default bind socket for `meldkin-relay`.
pub const DEFAULT_RELAY_BIND: &str = "0.0.0.0:8080";
/// Default public base URL used for OAuth issuer and RFC 9728 metadata.
pub const DEFAULT_PUBLIC_BASE_URL: &str = "https://mcp.meldkin.com";
/// Default SQLite database path.
pub const DEFAULT_DB_PATH: &str = "meldkin-relay.db";

/// Default official AI web platform OAuth callback hosts (supports `*.domain` suffix).
pub const DEFAULT_ALLOWED_REDIRECT_HOSTS: &[&str] = &[
    "gemini.google.com",
    "*.google.com",
    "*.googleusercontent.com",
    "chat.openai.com",
    "chatgpt.com",
    "claude.ai",
    "console.anthropic.com",
];

/// Default per-user MCP requests per minute (`0` disables rate limiting).
pub const DEFAULT_RATE_LIMIT_PER_MIN: u32 = 60;
/// Default maximum concurrent online devices per user (`0` = unlimited).
pub const DEFAULT_MAX_ACTIVE_DEVICES_PER_USER: usize = 1;
/// Default WebSocket idle timeout in seconds (`0` disables idle timeout).
pub const DEFAULT_WS_IDLE_TIMEOUT_SECS: u64 = 0;

/// Runtime configuration loaded from environment variables.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub bind_addr: String,
    pub public_base_url: String,
    pub jwt_secret: String,
    pub db_path: PathBuf,
    pub allowed_redirect_hosts: HashSet<String>,
    pub allow_localhost_redirect: bool,
    pub rate_limit_per_min: u32,
    pub max_active_devices_per_user: usize,
    pub ws_idle_timeout_secs: u64,
    pub beta_signup_enabled: bool,
    pub admin_token: Option<String>,
    pub admin_totp_secret: Option<Vec<u8>>,
}

fn parse_totp_secret(raw: Option<String>) -> Result<Option<Vec<u8>>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let decoded = STANDARD
        .decode(trimmed)
        .map_err(|_| "MELDKIN_ADMIN_TOTP_SECRET must be base64 of at least 16 bytes".to_owned())?;
    if decoded.len() < 16 {
        return Err("MELDKIN_ADMIN_TOTP_SECRET must be base64 of at least 16 bytes".to_owned());
    }
    Ok(Some(decoded))
}

impl RelayConfig {
    /// Loads configuration from environment variables with safe defaults.
    pub fn from_env() -> Result<Self, String> {
        let bind_addr = std::env::var("MELDKIN_RELAY_BIND")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_RELAY_BIND.to_owned());

        let public_base_url = std::env::var("MELDKIN_PUBLIC_BASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_PUBLIC_BASE_URL.to_owned())
            .trim_end_matches('/')
            .to_owned();

        let jwt_secret = std::env::var("MELDKIN_JWT_SECRET")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| "MELDKIN_JWT_SECRET environment variable must be set".to_owned())?;

        let db_path = std::env::var("MELDKIN_DB_PATH")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DB_PATH));

        let allowed_redirect_hosts = match std::env::var("MELDKIN_ALLOWED_REDIRECT_HOSTS") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            _ => DEFAULT_ALLOWED_REDIRECT_HOSTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        };

        let allow_localhost_redirect = std::env::var("MELDKIN_ALLOW_LOCALHOST_REDIRECT")
            .ok()
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });

        let rate_limit_per_min = std::env::var("MELDKIN_RATE_LIMIT_PER_MIN")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(DEFAULT_RATE_LIMIT_PER_MIN);

        let max_active_devices_per_user = std::env::var("MELDKIN_MAX_ACTIVE_DEVICES_PER_USER")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_MAX_ACTIVE_DEVICES_PER_USER);

        let ws_idle_timeout_secs = std::env::var("MELDKIN_WS_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_WS_IDLE_TIMEOUT_SECS);

        let beta_signup_enabled = std::env::var("MELDKIN_BETA_SIGNUP_ENABLED")
            .ok()
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true);

        let admin_token = std::env::var("MELDKIN_ADMIN_TOKEN")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());

        let admin_totp_secret = parse_totp_secret(std::env::var("MELDKIN_ADMIN_TOTP_SECRET").ok())?;

        Ok(Self {
            bind_addr,
            public_base_url,
            jwt_secret,
            db_path,
            allowed_redirect_hosts,
            allow_localhost_redirect,
            rate_limit_per_min,
            max_active_devices_per_user,
            ws_idle_timeout_secs,
            beta_signup_enabled,
            admin_token,
            admin_totp_secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn from_env_requires_jwt_secret_and_parses_defaults() {
        let _guard = ENV_LOCK.lock().expect("lock");
        let prev_secret = std::env::var_os("MELDKIN_JWT_SECRET");
        std::env::remove_var("MELDKIN_JWT_SECRET");

        assert!(RelayConfig::from_env().is_err());

        std::env::set_var("MELDKIN_JWT_SECRET", "unit-test-secret-key-32-bytes-long");
        let cfg = RelayConfig::from_env().expect("from_env");
        assert_eq!(cfg.bind_addr, DEFAULT_RELAY_BIND);
        assert_eq!(cfg.public_base_url, DEFAULT_PUBLIC_BASE_URL);
        assert!(cfg.allowed_redirect_hosts.contains("claude.ai"));
        assert!(cfg.allowed_redirect_hosts.contains("chatgpt.com"));
        assert!(!cfg.allow_localhost_redirect);
        assert_eq!(cfg.rate_limit_per_min, DEFAULT_RATE_LIMIT_PER_MIN);
        assert_eq!(
            cfg.max_active_devices_per_user,
            DEFAULT_MAX_ACTIVE_DEVICES_PER_USER
        );
        assert_eq!(cfg.ws_idle_timeout_secs, DEFAULT_WS_IDLE_TIMEOUT_SECS);
        assert!(cfg.beta_signup_enabled);
        assert!(cfg.admin_token.is_none());

        match prev_secret {
            Some(v) => std::env::set_var("MELDKIN_JWT_SECRET", v),
            None => std::env::remove_var("MELDKIN_JWT_SECRET"),
        }
    }

    #[test]
    fn parse_totp_secret_accepts_and_rejects() {
        assert_eq!(parse_totp_secret(None).expect("none"), None);
        assert_eq!(parse_totp_secret(Some(String::new())).expect("empty"), None);
        assert_eq!(
            parse_totp_secret(Some("   ".to_owned())).expect("whitespace"),
            None
        );

        let encoded_20_zeros = STANDARD.encode([0_u8; 20]);
        assert_eq!(
            parse_totp_secret(Some(encoded_20_zeros)).expect("20 zeros"),
            Some(vec![0_u8; 20])
        );

        assert!(parse_totp_secret(Some("AAAA".to_owned())).is_err());
    }
}
