//! SQLite persistence (`users`, `devices`, `oauth_clients`, `oauth_auth_codes`, `oauth_refresh_tokens`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;

type PendingUsageMap = HashMap<(String, String), [i64; 4]>;

const MAX_LOGIN_FAILURES: i64 = 5;
const LOCKOUT_BASE_SECS: i64 = 60;
const LOCKOUT_MAX_SECS: i64 = 3600;

/// Errors returned by [`SqliteStore`].
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("password hashing error: {0}")]
    PasswordHash(String),
    #[error("invalid or expired credential")]
    InvalidCredential,
    #[error("not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: String,
    pub email: String,
}

#[derive(Debug, Clone)]
pub struct DeviceRecord {
    pub id: String,
    pub user_id: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct DeviceStatusRecord {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthCodeInput {
    pub raw_code: String,
    pub client_id: String,
    pub user_id: String,
    pub device_id: String,
    pub allowed_devices: Vec<String>,
    pub allowed_device_gens: Vec<(String, i64)>,
    pub scope: String,
    pub allowed_roots: Vec<String>,
    pub code_challenge: String,
    pub redirect_uri: String,
    pub ttl_secs: i64,
}

#[derive(Debug, Clone)]
pub struct AuthCodeRecord {
    pub client_id: String,
    pub user_id: String,
    pub device_id: String,
    pub allowed_devices: Vec<String>,
    pub allowed_device_gens: Vec<(String, i64)>,
    pub scope: String,
    pub allowed_roots: Vec<String>,
    pub code_challenge: String,
    pub redirect_uri: String,
}

#[derive(Debug, Clone)]
pub struct RefreshTokenRecord {
    pub client_id: String,
    pub user_id: String,
    pub device_id: String,
    pub allowed_devices: Vec<String>,
    pub allowed_device_gens: Vec<(String, i64)>,
    pub scope: String,
    pub allowed_roots: Vec<String>,
}

/// Aggregated MCP usage outcome for daily frequency reporting (metadata-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageOutcome {
    Ok,
    Offline,
    RateLimited,
    Error,
}

#[derive(Debug, Clone)]
pub struct InviteSummary {
    pub label: String,
    pub max_uses: i64,
    pub used_count: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct DailyUsageRow {
    pub day_utc: String,
    pub active_users: i64,
    pub ok_count: i64,
    pub offline_count: i64,
    pub rate_limited_count: i64,
    pub error_count: i64,
}

#[derive(Debug, Clone)]
pub struct UserUsageRow {
    pub user_id: String,
    pub email: String,
    pub plan: String,
    pub device_count: i64,
    pub online_devices: i64,
    pub ok_count_7d: i64,
    pub offline_count_7d: i64,
    pub rate_limited_count_7d: i64,
    pub error_count_7d: i64,
}

#[derive(Debug, Clone)]
pub struct FeedbackItem {
    pub id: String,
    pub user_email: Option<String>,
    pub device_id: Option<String>,
    pub category: String,
    pub title: String,
    pub message: String,
    pub app_version: String,
    pub os: String,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewFeedbackInput {
    pub user_id: Option<String>,
    pub device_id: Option<String>,
    pub ip_hash: String,
    pub category: String,
    pub title: String,
    pub message: String,
    pub content_hash: String,
    pub app_version: String,
    pub os: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedbackSubmitOutcome {
    Created(String),
    QuotaExceeded,
    Duplicate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairConfirmOutcome {
    Confirmed,
    AlreadyConfirmed,
    NotFound,
    InvalidCredential,
    Expired,
    Revoked,
    Conflict,
}

#[derive(Debug, Clone)]
pub struct AuditEventRecord {
    pub id: i64,
    pub created_at: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone)]
pub struct AdminStats {
    pub total_users: i64,
    pub total_devices: i64,
    pub revoked_devices: i64,
    pub online_devices: i64,
    pub total_oauth_clients: i64,
    pub dau_today: i64,
    pub wau_7d: i64,
    pub requests_today: i64,
    pub requests_7d: i64,
    pub new_feedback_count: i64,
    pub invites: Vec<InviteSummary>,
    pub daily_totals: Vec<DailyUsageRow>,
    pub user_usage_7d: Vec<UserUsageRow>,
    pub feedback_items: Vec<FeedbackItem>,
}

/// Thread-safe SQLite store for `meldkin-relay`.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    pending_usage: Arc<Mutex<PendingUsageMap>>,
}

impl SqliteStore {
    /// Opens (or creates) the SQLite database at `path` and initializes the 5 core tables.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            pending_usage: Arc::new(Mutex::new(PendingUsageMap::new())),
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'free',
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                oauth_gen INTEGER NOT NULL DEFAULT 1,
                revoked_at INTEGER,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS oauth_clients (
                client_id TEXT PRIMARY KEY,
                client_name TEXT NOT NULL,
                redirect_uris_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS oauth_auth_codes (
                code_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                allowed_devices_json TEXT NOT NULL DEFAULT '[]',
                allowed_device_gens_json TEXT NOT NULL DEFAULT '[]',
                scope TEXT NOT NULL,
                allowed_roots_json TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS oauth_counters (
                name TEXT PRIMARY KEY,
                val INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO oauth_counters (name, val) VALUES ('device_oauth_gen', 1);

            CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                token_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                allowed_devices_json TEXT NOT NULL DEFAULT '[]',
                allowed_device_gens_json TEXT NOT NULL DEFAULT '[]',
                scope TEXT NOT NULL,
                allowed_roots_json TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS beta_invites (
                code_hash TEXT PRIMARY KEY,
                label TEXT NOT NULL DEFAULT '',
                max_uses INTEGER NOT NULL DEFAULT 1,
                used_count INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER,
                revoked_at INTEGER,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mcp_usage_daily (
                day_utc TEXT NOT NULL,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                ok_count INTEGER NOT NULL DEFAULT 0,
                offline_count INTEGER NOT NULL DEFAULT 0,
                rate_limited_count INTEGER NOT NULL DEFAULT 0,
                error_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (day_utc, user_id)
            );

            CREATE TABLE IF NOT EXISTS feedback_items (
                id TEXT PRIMARY KEY,
                user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
                device_id TEXT,
                ip_hash TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                app_version TEXT NOT NULL DEFAULT '',
                os TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'new',
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_feedback_created ON feedback_items(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_feedback_user_created ON feedback_items(user_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_feedback_ip_created ON feedback_items(ip_hash, created_at);

            CREATE TABLE IF NOT EXISTS pending_device_pairings (
                pair_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_name TEXT NOT NULL,
                new_token_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                confirmed_at INTEGER,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pending_pairings_device ON pending_device_pairings(device_id, user_id);

            CREATE TABLE IF NOT EXISTS login_attempts (
                key TEXT PRIMARY KEY,
                failures INTEGER NOT NULL,
                locked_until INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at INTEGER NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS admin_totp_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                last_step INTEGER NOT NULL
            );
            "#,
        )?;

        // Safe additive migrations for existing databases.
        ensure_table_column(
            &conn,
            "users",
            "plan",
            "ALTER TABLE users ADD COLUMN plan TEXT NOT NULL DEFAULT 'free'",
        )?;
        ensure_table_column(
            &conn,
            "devices",
            "oauth_gen",
            "ALTER TABLE devices ADD COLUMN oauth_gen INTEGER NOT NULL DEFAULT 1",
        )?;
        ensure_table_column(
            &conn,
            "oauth_auth_codes",
            "allowed_devices_json",
            "ALTER TABLE oauth_auth_codes ADD COLUMN allowed_devices_json TEXT NOT NULL DEFAULT '[]'",
        )?;
        ensure_table_column(
            &conn,
            "oauth_auth_codes",
            "allowed_device_gens_json",
            "ALTER TABLE oauth_auth_codes ADD COLUMN allowed_device_gens_json TEXT NOT NULL DEFAULT '[]'",
        )?;
        ensure_table_column(
            &conn,
            "oauth_refresh_tokens",
            "allowed_devices_json",
            "ALTER TABLE oauth_refresh_tokens ADD COLUMN allowed_devices_json TEXT NOT NULL DEFAULT '[]'",
        )?;
        ensure_table_column(
            &conn,
            "oauth_refresh_tokens",
            "allowed_device_gens_json",
            "ALTER TABLE oauth_refresh_tokens ADD COLUMN allowed_device_gens_json TEXT NOT NULL DEFAULT '[]'",
        )?;
        ensure_table_column(
            &conn,
            "users",
            "session_gen",
            "ALTER TABLE users ADD COLUMN session_gen INTEGER NOT NULL DEFAULT 1",
        )?;
        ensure_table_column(
            &conn,
            "oauth_refresh_tokens",
            "family_id",
            "ALTER TABLE oauth_refresh_tokens ADD COLUMN family_id TEXT NOT NULL DEFAULT ''",
        )?;
        conn.execute(
            "UPDATE oauth_refresh_tokens SET family_id = token_hash WHERE family_id = ''",
            [],
        )?;
        Ok(())
    }

    /// Creates a beta invite code (storing only its SHA-256 `code_hash`).
    pub fn create_beta_invite(
        &self,
        raw_code: &str,
        label: &str,
        max_uses: i64,
        ttl_days: Option<i64>,
    ) -> Result<(), StoreError> {
        let code_hash = sha256_hex(raw_code.trim());
        let now = now_unix_secs();
        let expires_at = ttl_days.map(|days| now + days.saturating_mul(86_400));
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO beta_invites (code_hash, label, max_uses, used_count, expires_at, revoked_at, created_at)
             VALUES (?1, ?2, ?3, 0, ?4, NULL, ?5)",
            params![code_hash, label.trim(), max_uses.max(1), expires_at, now],
        )?;
        Ok(())
    }

    /// Atomically consumes a beta invite code and creates a user in a single SQLite transaction.
    /// If `email` already exists, the transaction rolls back so `used_count` is not consumed.
    pub fn register_user_with_invite(
        &self,
        raw_invite: &str,
        email: &str,
        password: &str,
    ) -> Result<UserRecord, StoreError> {
        let code_hash = sha256_hex(raw_invite.trim());
        let normalized_email = email.trim().to_ascii_lowercase();
        if normalized_email.is_empty() || !normalized_email.contains('@') {
            return Err(StoreError::InvalidCredential);
        }
        let password_hash = hash_password(password)?;
        let user_id = Uuid::new_v4().to_string();
        let now = now_unix_secs();

        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;

        let updated = tx.execute(
            "UPDATE beta_invites
             SET used_count = used_count + 1
             WHERE code_hash = ?1
               AND revoked_at IS NULL
               AND used_count < max_uses
               AND (expires_at IS NULL OR expires_at > ?2)",
            params![code_hash, now],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidCredential);
        }

        tx.execute(
            "INSERT INTO users (id, email, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![user_id, normalized_email, password_hash, now],
        )?;
        tx.commit()?;

        Ok(UserRecord {
            id: user_id,
            email: normalized_email,
        })
    }

    /// Lists all devices (including revoked) belonging to `user_id` for the `/account` portal.
    pub fn list_user_devices_with_status(
        &self,
        user_id: &str,
    ) -> Result<Vec<DeviceStatusRecord>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, user_id, name, created_at, revoked_at
             FROM devices WHERE user_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![user_id], |r| {
            Ok(DeviceStatusRecord {
                id: r.get(0)?,
                user_id: r.get(1)?,
                name: r.get(2)?,
                created_at: r.get(3)?,
                revoked_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Revokes a device owned by `user_id` and all its OAuth refresh tokens atomically.
    pub fn revoke_device(&self, user_id: &str, device_id: &str) -> Result<bool, StoreError> {
        let now = now_unix_secs();
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let next_gen = next_device_oauth_gen(&tx)?;
        let affected = tx.execute(
            "UPDATE devices SET revoked_at = ?1, oauth_gen = ?2
             WHERE id = ?3 AND user_id = ?4 AND revoked_at IS NULL",
            params![now, next_gen, device_id, user_id],
        )?;
        if affected > 0 {
            tx.execute(
                "UPDATE oauth_refresh_tokens SET revoked_at = ?1
                 WHERE device_id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
                params![now, device_id, user_id],
            )?;
            // Strip the revoked device from any multi-device refresh tokens so Reactivate
            // never silently restores prior OAuth grants without explicit re-authorization.
            let multi_rows: Vec<(String, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT token_hash, allowed_devices_json FROM oauth_refresh_tokens
                     WHERE user_id = ?1 AND revoked_at IS NULL AND allowed_devices_json != '[]'",
                )?;
                let mapped = stmt.query_map(params![user_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                mapped.filter_map(Result::ok).collect()
            };
            for (tok_hash, raw_json) in multi_rows {
                if let Ok(mut devs) = serde_json::from_str::<Vec<String>>(&raw_json) {
                    let orig_len = devs.len();
                    devs.retain(|d| d != device_id);
                    if devs.len() != orig_len {
                        let next_json = serde_json::to_string(&devs)?;
                        if devs.is_empty() {
                            tx.execute(
                                "UPDATE oauth_refresh_tokens SET allowed_devices_json = ?1, revoked_at = ?2 WHERE token_hash = ?3",
                                params![next_json, now, tok_hash],
                            )?;
                        } else {
                            tx.execute(
                                "UPDATE oauth_refresh_tokens SET allowed_devices_json = ?1 WHERE token_hash = ?2",
                                params![next_json, tok_hash],
                            )?;
                        }
                    }
                }
            }
            tx.execute(
                "UPDATE oauth_auth_codes SET used_at = ?1
                 WHERE device_id = ?2 AND user_id = ?3 AND used_at IS NULL",
                params![now, device_id, user_id],
            )?;
            // Strip the revoked device from any pending multi-device auth codes too.
            let multi_code_rows: Vec<(String, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT code_hash, allowed_devices_json FROM oauth_auth_codes
                     WHERE user_id = ?1 AND used_at IS NULL AND allowed_devices_json != '[]'",
                )?;
                let mapped = stmt.query_map(params![user_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                mapped.filter_map(Result::ok).collect()
            };
            for (code_hash, raw_json) in multi_code_rows {
                if let Ok(mut devs) = serde_json::from_str::<Vec<String>>(&raw_json) {
                    let orig_len = devs.len();
                    devs.retain(|d| d != device_id);
                    if devs.len() != orig_len {
                        let next_json = serde_json::to_string(&devs)?;
                        if devs.is_empty() {
                            tx.execute(
                                "UPDATE oauth_auth_codes SET allowed_devices_json = ?1, used_at = ?2 WHERE code_hash = ?3",
                                params![next_json, now, code_hash],
                            )?;
                        } else {
                            tx.execute(
                                "UPDATE oauth_auth_codes SET allowed_devices_json = ?1 WHERE code_hash = ?2",
                                params![next_json, code_hash],
                            )?;
                        }
                    }
                }
            }
            tx.execute(
                "DELETE FROM pending_device_pairings
                 WHERE device_id = ?1 AND user_id = ?2 AND confirmed_at IS NULL",
                params![device_id, user_id],
            )?;
        }
        tx.commit()?;
        Ok(affected > 0)
    }

    /// Reactivates a previously revoked device owned by `user_id` so its existing token works again.
    pub fn reactivate_device(&self, user_id: &str, device_id: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let affected = conn.execute(
            "UPDATE devices SET revoked_at = NULL
             WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NOT NULL",
            params![device_id, user_id],
        )?;
        Ok(affected > 0)
    }

    /// Permanently removes a revoked device owned by `user_id` so its `device_id` can be re-added.
    pub fn delete_revoked_device(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let affected = conn.execute(
            "DELETE FROM devices WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NOT NULL",
            params![device_id, user_id],
        )?;
        Ok(affected > 0)
    }

    /// Creates a new user with an Argon2id password hash.
    pub fn create_user(&self, email: &str, password: &str) -> Result<UserRecord, StoreError> {
        let id = Uuid::new_v4().to_string();
        let normalized_email = email.trim().to_ascii_lowercase();
        let password_hash = hash_password(password)?;
        let now = now_unix_secs();

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO users (id, email, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, normalized_email, password_hash, now],
        )?;
        Ok(UserRecord {
            id,
            email: normalized_email,
        })
    }

    /// Authenticates a user by email and password using Argon2.
    pub fn authenticate_user(&self, email: &str, password: &str) -> Result<UserRecord, StoreError> {
        let normalized_email = email.trim().to_ascii_lowercase();
        let row: Option<(String, String, String)> = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.query_row(
                "SELECT id, email, password_hash FROM users WHERE email = ?1",
                params![normalized_email],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
        };

        let Some((id, stored_email, password_hash)) = row else {
            return Err(StoreError::InvalidCredential);
        };
        if !verify_password(password, &password_hash)? {
            return Err(StoreError::InvalidCredential);
        }
        Ok(UserRecord {
            id,
            email: stored_email,
        })
    }

    /// Returns the current session generation for `user_id`, or `None` if the user does not exist.
    pub fn user_session_gen(&self, user_id: &str) -> Result<Option<i64>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT session_gen FROM users WHERE id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    /// Resets a user's password (Argon2id) and returns their email if the user exists.
    pub fn set_user_password(
        &self,
        user_id: &str,
        new_password: &str,
    ) -> Result<Option<String>, StoreError> {
        let password_hash = hash_password(new_password)?;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let affected = conn.execute(
            "UPDATE users SET password_hash = ?1, session_gen = session_gen + 1 WHERE id = ?2",
            params![password_hash, user_id],
        )?;
        if affected == 0 {
            return Ok(None);
        }
        let email: Option<String> = conn
            .query_row(
                "SELECT email FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(email)
    }

    /// Verifies `current_password` and updates `users.password_hash` to `new_password`.
    pub fn change_user_password(
        &self,
        user_id: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), StoreError> {
        let stored_hash: String = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.query_row(
                "SELECT password_hash FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::InvalidCredential)?
        };
        if !verify_password(current_password, &stored_hash)? {
            return Err(StoreError::InvalidCredential);
        }
        let next_hash = hash_password(new_password)?;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE users SET password_hash = ?1, session_gen = session_gen + 1 WHERE id = ?2",
            params![next_hash, user_id],
        )?;
        Ok(())
    }

    /// Looks up a user by ID (used when a verified session cookie is present).
    pub fn get_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT id, email FROM users WHERE id = ?1",
            params![user_id],
            |r| {
                Ok(UserRecord {
                    id: r.get(0)?,
                    email: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Registers a device for `user_id`, or rotates its token & clears `revoked_at` if already owned by `user_id`.
    pub fn upsert_and_rotate_device(
        &self,
        device_id: &str,
        user_id: &str,
        name: &str,
        raw_device_token: &str,
    ) -> Result<DeviceRecord, StoreError> {
        let token_hash = sha256_hex(raw_device_token);
        let now = now_unix_secs();
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;

        let existing_owner: Option<String> = tx
            .query_row(
                "SELECT user_id FROM devices WHERE id = ?1",
                params![device_id],
                |r| r.get(0),
            )
            .optional()?;

        match existing_owner {
            Some(owner) if owner == user_id => {
                tx.execute(
                    "UPDATE devices SET name = ?1, token_hash = ?2, revoked_at = NULL
                     WHERE id = ?3 AND user_id = ?4",
                    params![name, token_hash, device_id, user_id],
                )?;
            }
            Some(_) => return Err(StoreError::InvalidCredential),
            None => {
                let next_gen = next_device_oauth_gen(&tx)?;
                tx.execute(
                    "INSERT INTO devices (id, user_id, name, token_hash, oauth_gen, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![device_id, user_id, name, token_hash, next_gen, now],
                )?;
            }
        }
        tx.commit()?;
        Ok(DeviceRecord {
            id: device_id.to_owned(),
            user_id: user_id.to_owned(),
            name: name.to_owned(),
        })
    }

    /// Starts a two-phase device pairing without modifying `devices` yet so any existing token stays valid.
    pub fn begin_device_pairing(
        &self,
        device_id: &str,
        user_id: &str,
        name: &str,
        raw_new_token: &str,
        ttl_secs: i64,
    ) -> Result<String, StoreError> {
        let new_token_hash = sha256_hex(raw_new_token);
        let now = now_unix_secs();
        let expires_at = now + ttl_secs;
        let pair_id = Uuid::new_v4().to_string();

        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;

        let existing: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT user_id, revoked_at FROM devices WHERE id = ?1",
                params![device_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        if let Some((owner, revoked_at)) = existing {
            if owner != user_id {
                return Err(StoreError::InvalidCredential);
            }
            if revoked_at.is_some() {
                return Err(StoreError::NotFound("device is revoked".to_owned()));
            }
        }

        // Remove stale unconfirmed pairings for this device so only the latest attempt is pending.
        tx.execute(
            "DELETE FROM pending_device_pairings
             WHERE device_id = ?1 AND user_id = ?2 AND confirmed_at IS NULL",
            params![device_id, user_id],
        )?;

        tx.execute(
            "INSERT INTO pending_device_pairings
             (pair_id, device_id, user_id, device_name, new_token_hash, expires_at, confirmed_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
            params![pair_id, device_id, user_id, name, new_token_hash, expires_at, now],
        )?;
        tx.commit()?;
        Ok(pair_id)
    }

    /// Confirms a pending pairing once Desktop has persisted `raw_new_token`, rotating `devices.token_hash` atomically.
    /// Idempotent when retried with the exact same `(pair_id, device_id, raw_new_token)` after confirmation.
    pub fn confirm_device_pairing(
        &self,
        pair_id: &str,
        device_id: &str,
        raw_new_token: &str,
    ) -> Result<PairConfirmOutcome, StoreError> {
        let presented_hash = sha256_hex(raw_new_token);
        let now = now_unix_secs();

        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;

        #[allow(clippy::type_complexity)]
        let row: Option<(String, String, String, String, i64, Option<i64>)> = tx
            .query_row(
                "SELECT device_id, user_id, device_name, new_token_hash, expires_at, confirmed_at
                 FROM pending_device_pairings WHERE pair_id = ?1",
                params![pair_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;

        let Some((row_device_id, user_id, device_name, expected_hash, expires_at, confirmed_at)) =
            row
        else {
            return Ok(PairConfirmOutcome::NotFound);
        };

        if row_device_id != device_id
            || !bool::from(presented_hash.as_bytes().ct_eq(expected_hash.as_bytes()))
        {
            return Ok(PairConfirmOutcome::InvalidCredential);
        }

        if confirmed_at.is_some() {
            let current: Option<(String, String, Option<i64>)> = tx
                .query_row(
                    "SELECT user_id, token_hash, revoked_at FROM devices WHERE id = ?1",
                    params![device_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            return match current {
                None => Ok(PairConfirmOutcome::NotFound),
                Some((owner, _, _)) if owner != user_id => Ok(PairConfirmOutcome::Conflict),
                Some((_, _, Some(_))) => Ok(PairConfirmOutcome::Revoked),
                Some((_, cur_hash, None))
                    if bool::from(cur_hash.as_bytes().ct_eq(expected_hash.as_bytes())) =>
                {
                    Ok(PairConfirmOutcome::AlreadyConfirmed)
                }
                Some(_) => Ok(PairConfirmOutcome::Conflict),
            };
        }

        if now > expires_at {
            return Ok(PairConfirmOutcome::Expired);
        }

        let existing: Option<(String, Option<i64>)> = tx
            .query_row(
                "SELECT user_id, revoked_at FROM devices WHERE id = ?1",
                params![device_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        match existing {
            Some((owner, _)) if owner != user_id => return Ok(PairConfirmOutcome::Conflict),
            Some((_, Some(_))) => return Ok(PairConfirmOutcome::Revoked),
            Some(_) => {
                let updated = tx.execute(
                    "UPDATE devices SET name = ?1, token_hash = ?2
                     WHERE id = ?3 AND user_id = ?4 AND revoked_at IS NULL",
                    params![device_name, expected_hash, device_id, user_id],
                )?;
                if updated != 1 {
                    return Ok(PairConfirmOutcome::Revoked);
                }
            }
            None => {
                let next_gen = next_device_oauth_gen(&tx)?;
                tx.execute(
                    "INSERT INTO devices (id, user_id, name, token_hash, oauth_gen, revoked_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
                    params![device_id, user_id, device_name, expected_hash, next_gen, now],
                )?;
            }
        }

        tx.execute(
            "UPDATE pending_device_pairings SET confirmed_at = ?1
             WHERE pair_id = ?2 AND confirmed_at IS NULL",
            params![now, pair_id],
        )?;
        tx.commit()?;
        Ok(PairConfirmOutcome::Confirmed)
    }

    /// Registers a device for `user_id`, storing only the SHA-256 hash of `raw_device_token`.
    pub fn register_device(
        &self,
        device_id: &str,
        user_id: &str,
        name: &str,
        raw_device_token: &str,
    ) -> Result<DeviceRecord, StoreError> {
        let token_hash = sha256_hex(raw_device_token);
        let now = now_unix_secs();
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let next_gen = next_device_oauth_gen(&tx)?;
        tx.execute(
            "INSERT INTO devices (id, user_id, name, token_hash, oauth_gen, revoked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
            params![device_id, user_id, name, token_hash, next_gen, now],
        )?;
        tx.commit()?;
        Ok(DeviceRecord {
            id: device_id.to_owned(),
            user_id: user_id.to_owned(),
            name: name.to_owned(),
        })
    }

    /// Lists non-revoked devices belonging to `user_id`.
    pub fn list_user_devices(&self, user_id: &str) -> Result<Vec<DeviceRecord>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, user_id, name FROM devices WHERE user_id = ?1 AND revoked_at IS NULL ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![user_id], |r| {
            Ok(DeviceRecord {
                id: r.get(0)?,
                user_id: r.get(1)?,
                name: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Verifies `(device_id, raw_device_token)` against the stored SHA-256 `token_hash`.
    pub fn verify_device_token(
        &self,
        device_id: &str,
        raw_device_token: &str,
    ) -> Result<DeviceRecord, StoreError> {
        let token_hash = sha256_hex(raw_device_token);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let record = conn
            .query_row(
                "SELECT id, user_id, name FROM devices
                 WHERE id = ?1 AND token_hash = ?2 AND revoked_at IS NULL",
                params![device_id, token_hash],
                |r| {
                    Ok(DeviceRecord {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        name: r.get(2)?,
                    })
                },
            )
            .optional()?;
        record.ok_or(StoreError::InvalidCredential)
    }

    /// Saves a dynamically registered OAuth client.
    pub fn insert_oauth_client(&self, client: &OAuthClientRecord) -> Result<(), StoreError> {
        let redirect_uris_json = serde_json::to_string(&client.redirect_uris)?;
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                client.client_id,
                client.client_name,
                redirect_uris_json,
                now
            ],
        )?;
        Ok(())
    }

    /// Fetches a registered OAuth client by `client_id`.
    pub fn get_oauth_client(&self, client_id: &str) -> Result<OAuthClientRecord, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT client_id, client_name, redirect_uris_json FROM oauth_clients WHERE client_id = ?1",
                params![client_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((id, name, uris_json)) = row else {
            return Err(StoreError::NotFound(format!("oauth_client '{client_id}'")));
        };
        let redirect_uris: Vec<String> = serde_json::from_str(&uris_json)?;
        Ok(OAuthClientRecord {
            client_id: id,
            client_name: name,
            redirect_uris,
        })
    }

    /// Stores a short-lived authorization code (hashed with SHA-256).
    pub fn create_auth_code(&self, input: AuthCodeInput) -> Result<(), StoreError> {
        let code_hash = sha256_hex(&input.raw_code);
        let allowed_roots_json = serde_json::to_string(&input.allowed_roots)?;
        let allowed_devices_json = serde_json::to_string(&input.allowed_devices)?;
        let allowed_device_gens_json = serde_json::to_string(&input.allowed_device_gens)?;
        let expires_at = now_unix_secs() + input.ttl_secs;

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO oauth_auth_codes
             (code_hash, client_id, user_id, device_id, allowed_devices_json, allowed_device_gens_json, scope, allowed_roots_json, code_challenge, redirect_uri, expires_at, used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL)",
            params![
                code_hash,
                input.client_id,
                input.user_id,
                input.device_id,
                allowed_devices_json,
                allowed_device_gens_json,
                input.scope,
                allowed_roots_json,
                input.code_challenge,
                input.redirect_uri,
                expires_at
            ],
        )?;
        Ok(())
    }

    /// Atomically consumes a single-use authorization code, enforcing `used_at IS NULL`,
    /// non-expiry, and exact `client_id` + `redirect_uri` match.
    pub fn consume_auth_code(
        &self,
        raw_code: &str,
        expected_client_id: &str,
        expected_redirect_uri: &str,
    ) -> Result<AuthCodeRecord, StoreError> {
        let code_hash = sha256_hex(raw_code);
        let now = now_unix_secs();

        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;

        let updated = tx.execute(
            "UPDATE oauth_auth_codes
             SET used_at = ?1
             WHERE code_hash = ?2
               AND used_at IS NULL
               AND expires_at > ?1
               AND client_id = ?3
               AND redirect_uri = ?4",
            params![now, code_hash, expected_client_id, expected_redirect_uri],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidCredential);
        }

        let row: (
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
        ) = tx.query_row(
            "SELECT client_id, user_id, device_id, allowed_devices_json, allowed_device_gens_json, scope, allowed_roots_json, code_challenge, redirect_uri
             FROM oauth_auth_codes WHERE code_hash = ?1",
            params![code_hash],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )?;
        tx.commit()?;

        let allowed_devices: Vec<String> = serde_json::from_str(&row.3)?;
        let allowed_device_gens: Vec<(String, i64)> = serde_json::from_str(&row.4)?;
        let allowed_roots: Vec<String> = serde_json::from_str(&row.6)?;
        Ok(AuthCodeRecord {
            client_id: row.0,
            user_id: row.1,
            device_id: row.2,
            allowed_devices,
            allowed_device_gens,
            scope: row.5,
            allowed_roots,
            code_challenge: row.7,
            redirect_uri: row.8,
        })
    }

    /// Increments today's UTC usage counter for `user_id` in memory (metadata-only, zero payload).
    pub fn record_mcp_usage(&self, user_id: &str, outcome: UsageOutcome) -> Result<(), StoreError> {
        let day_utc = day_utc_from_unix(now_unix_secs());
        let slot = match outcome {
            UsageOutcome::Ok => 0,
            UsageOutcome::Offline => 1,
            UsageOutcome::RateLimited => 2,
            UsageOutcome::Error => 3,
        };
        let mut pending = self.pending_usage.lock().unwrap_or_else(|e| e.into_inner());
        let entry = pending
            .entry((day_utc, user_id.to_owned()))
            .or_insert([0; 4]);
        entry[slot] += 1;
        Ok(())
    }

    /// Flushes buffered MCP usage counters into `mcp_usage_daily` in a single transaction.
    pub fn flush_usage(&self) -> Result<u64, StoreError> {
        let drained = {
            let mut pending = self.pending_usage.lock().unwrap_or_else(|e| e.into_inner());
            if pending.is_empty() {
                return Ok(0);
            }
            std::mem::take(&mut *pending)
        };

        let count = drained.len() as u64;
        let res: Result<(), StoreError> = {
            let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let tx = conn.transaction()?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO mcp_usage_daily (day_utc, user_id, ok_count, offline_count, rate_limited_count, error_count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(day_utc, user_id) DO UPDATE SET
                       ok_count = ok_count + excluded.ok_count,
                       offline_count = offline_count + excluded.offline_count,
                       rate_limited_count = rate_limited_count + excluded.rate_limited_count,
                       error_count = error_count + excluded.error_count",
                )?;
                for ((day_utc, user_id), counts) in &drained {
                    stmt.execute(params![
                        day_utc, user_id, counts[0], counts[1], counts[2], counts[3]
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        };

        if let Err(err) = res {
            // Restore drained counters so no usage counts are lost on a transient SQLite failure.
            let mut pending = self.pending_usage.lock().unwrap_or_else(|e| e.into_inner());
            for (key, counts) in drained {
                let entry = pending.entry(key).or_insert([0; 4]);
                for i in 0..4 {
                    entry[i] += counts[i];
                }
            }
            return Err(err);
        }

        Ok(count)
    }

    /// Loads aggregate user, device, invite, and 7d/14d frequency metrics for `/admin`.
    pub fn load_admin_stats(
        &self,
        online_keys: &[(String, String)],
    ) -> Result<AdminStats, StoreError> {
        let _ = self.flush_usage();
        let now = now_unix_secs();
        let today = day_utc_from_unix(now);
        let cutoff_7d = day_utc_from_unix(now.saturating_sub(6 * 86_400));
        let cutoff_14d = day_utc_from_unix(now.saturating_sub(13 * 86_400));

        let mut online_by_user: std::collections::HashMap<&str, i64> =
            std::collections::HashMap::new();
        for (uid, _) in online_keys {
            *online_by_user.entry(uid.as_str()).or_insert(0) += 1;
        }

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());

        let total_users: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
        let total_devices: i64 =
            conn.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))?;
        let revoked_devices: i64 = conn.query_row(
            "SELECT COUNT(*) FROM devices WHERE revoked_at IS NOT NULL",
            [],
            |r| r.get(0),
        )?;
        let total_oauth_clients: i64 =
            conn.query_row("SELECT COUNT(*) FROM oauth_clients", [], |r| r.get(0))?;

        let (dau_today, requests_today): (i64, i64) = conn.query_row(
            "SELECT COUNT(DISTINCT user_id),
                    COALESCE(SUM(ok_count + offline_count + rate_limited_count + error_count), 0)
             FROM mcp_usage_daily WHERE day_utc = ?1",
            params![today],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        let (wau_7d, requests_7d): (i64, i64) = conn.query_row(
            "SELECT COUNT(DISTINCT user_id),
                    COALESCE(SUM(ok_count + offline_count + rate_limited_count + error_count), 0)
             FROM mcp_usage_daily WHERE day_utc >= ?1",
            params![cutoff_7d],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        let mut inv_stmt = conn.prepare(
            "SELECT label, max_uses, used_count, expires_at, revoked_at, created_at
             FROM beta_invites ORDER BY created_at DESC LIMIT 50",
        )?;
        let invites = inv_stmt
            .query_map([], |r| {
                Ok(InviteSummary {
                    label: r.get(0)?,
                    max_uses: r.get(1)?,
                    used_count: r.get(2)?,
                    expires_at: r.get(3)?,
                    revoked_at: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut day_stmt = conn.prepare(
            "SELECT day_utc,
                    COUNT(DISTINCT user_id),
                    COALESCE(SUM(ok_count), 0),
                    COALESCE(SUM(offline_count), 0),
                    COALESCE(SUM(rate_limited_count), 0),
                    COALESCE(SUM(error_count), 0)
             FROM mcp_usage_daily
             WHERE day_utc >= ?1
             GROUP BY day_utc
             ORDER BY day_utc DESC",
        )?;
        let daily_totals = day_stmt
            .query_map(params![cutoff_14d], |r| {
                Ok(DailyUsageRow {
                    day_utc: r.get(0)?,
                    active_users: r.get(1)?,
                    ok_count: r.get(2)?,
                    offline_count: r.get(3)?,
                    rate_limited_count: r.get(4)?,
                    error_count: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut user_stmt = conn.prepare(
            "SELECT u.id, u.email, u.plan,
                    (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL),
                    COALESCE(SUM(CASE WHEN m.day_utc >= ?1 THEN m.ok_count ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN m.day_utc >= ?1 THEN m.offline_count ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN m.day_utc >= ?1 THEN m.rate_limited_count ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN m.day_utc >= ?1 THEN m.error_count ELSE 0 END), 0)
             FROM users u
             LEFT JOIN mcp_usage_daily m ON m.user_id = u.id
             GROUP BY u.id, u.email, u.plan
             ORDER BY (COALESCE(SUM(CASE WHEN m.day_utc >= ?1 THEN m.ok_count + m.offline_count + m.rate_limited_count + m.error_count ELSE 0 END), 0)) DESC,
                      u.created_at DESC
             LIMIT 50",
        )?;
        let user_usage_7d = user_stmt
            .query_map(params![cutoff_7d], |r| {
                let uid: String = r.get(0)?;
                let online_devices = online_by_user.get(uid.as_str()).copied().unwrap_or(0);
                Ok(UserUsageRow {
                    user_id: uid,
                    email: r.get(1)?,
                    plan: r.get(2)?,
                    device_count: r.get(3)?,
                    online_devices,
                    ok_count_7d: r.get(4)?,
                    offline_count_7d: r.get(5)?,
                    rate_limited_count_7d: r.get(6)?,
                    error_count_7d: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let new_feedback_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM feedback_items WHERE status = 'new'",
            [],
            |r| r.get(0),
        )?;

        let mut fb_stmt = conn.prepare(
            "SELECT f.id, u.email, f.device_id, f.category, f.title, f.message,
                    f.app_version, f.os, f.status, f.created_at
             FROM feedback_items f
             LEFT JOIN users u ON u.id = f.user_id
             ORDER BY f.created_at DESC
             LIMIT 50",
        )?;
        let feedback_items = fb_stmt
            .query_map([], |r| {
                Ok(FeedbackItem {
                    id: r.get(0)?,
                    user_email: r.get(1)?,
                    device_id: r.get(2)?,
                    category: r.get(3)?,
                    title: r.get(4)?,
                    message: r.get(5)?,
                    app_version: r.get(6)?,
                    os: r.get(7)?,
                    status: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(AdminStats {
            total_users,
            total_devices,
            revoked_devices,
            online_devices: online_keys.len() as i64,
            total_oauth_clients,
            dau_today,
            wau_7d,
            requests_today,
            requests_7d,
            new_feedback_count,
            invites,
            daily_totals,
            user_usage_7d,
            feedback_items,
        })
    }

    /// Atomically checks 24h anti-spam quota & duplicate content hash, then stores feedback.
    pub fn submit_feedback_atomic(
        &self,
        input: &NewFeedbackInput,
    ) -> Result<FeedbackSubmitOutcome, StoreError> {
        let now = now_unix_secs();
        let cutoff_24h = now - 86_400;
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;

        if let Some(uid) = input.user_id.as_deref() {
            let plan: Option<String> = tx
                .query_row("SELECT plan FROM users WHERE id = ?1", params![uid], |r| {
                    r.get(0)
                })
                .optional()?;
            let unlimited = plan.as_deref() == Some("unlimited");
            if !unlimited {
                let count_24h: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM feedback_items WHERE user_id = ?1 AND created_at >= ?2",
                    params![uid, cutoff_24h],
                    |r| r.get(0),
                )?;
                if count_24h >= 5 {
                    return Ok(FeedbackSubmitOutcome::QuotaExceeded);
                }
            }
            let dup: Option<String> = tx
                .query_row(
                    "SELECT id FROM feedback_items
                     WHERE content_hash = ?1 AND (user_id = ?2 OR ip_hash = ?3) AND created_at >= ?4
                     LIMIT 1",
                    params![input.content_hash, uid, input.ip_hash, cutoff_24h],
                    |r| r.get(0),
                )
                .optional()?;
            if dup.is_some() {
                return Ok(FeedbackSubmitOutcome::Duplicate);
            }
        } else {
            let count_24h: i64 = tx.query_row(
                "SELECT COUNT(*) FROM feedback_items WHERE ip_hash = ?1 AND created_at >= ?2",
                params![input.ip_hash, cutoff_24h],
                |r| r.get(0),
            )?;
            if count_24h >= 3 {
                return Ok(FeedbackSubmitOutcome::QuotaExceeded);
            }
            let dup: Option<String> = tx
                .query_row(
                    "SELECT id FROM feedback_items
                     WHERE content_hash = ?1 AND ip_hash = ?2 AND created_at >= ?3
                     LIMIT 1",
                    params![input.content_hash, input.ip_hash, cutoff_24h],
                    |r| r.get(0),
                )
                .optional()?;
            if dup.is_some() {
                return Ok(FeedbackSubmitOutcome::Duplicate);
            }
        }

        let id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO feedback_items
             (id, user_id, device_id, ip_hash, category, title, message, content_hash, app_version, os, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'new', ?11)",
            params![
                id,
                input.user_id,
                input.device_id,
                input.ip_hash,
                input.category,
                input.title,
                input.message,
                input.content_hash,
                input.app_version,
                input.os,
                now
            ],
        )?;
        tx.commit()?;
        Ok(FeedbackSubmitOutcome::Created(id))
    }

    /// Returns `true` when `user_id` has `plan = 'unlimited'`.
    pub fn is_user_unlimited(&self, user_id: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let plan: Option<String> = conn
            .query_row(
                "SELECT plan FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(plan.as_deref() == Some("unlimited"))
    }

    /// Updates a user's plan (`free` or `unlimited`).
    pub fn set_user_plan(&self, user_id: &str, plan: &str) -> Result<bool, StoreError> {
        if plan != "free" && plan != "unlimited" {
            return Err(StoreError::InvalidCredential);
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn.execute(
            "UPDATE users SET plan = ?1 WHERE id = ?2",
            params![plan, user_id],
        )?;
        Ok(changed > 0)
    }

    /// Updates the status of a feedback item (`new`, `reviewed`, `resolved`).
    pub fn update_feedback_status(&self, id: &str, status: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn.execute(
            "UPDATE feedback_items SET status = ?1 WHERE id = ?2",
            params![status, id],
        )?;
        Ok(changed > 0)
    }

    /// Deletes a feedback item by id.
    pub fn delete_feedback(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn.execute("DELETE FROM feedback_items WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    /// Returns `{ device_id -> oauth_gen }` for all active (`revoked_at IS NULL`) devices of `user_id`.
    pub fn active_device_oauth_gens(
        &self,
        user_id: &str,
    ) -> Result<std::collections::HashMap<String, i64>, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, oauth_gen FROM devices WHERE user_id = ?1 AND revoked_at IS NULL",
        )?;
        let rows = stmt.query_map(params![user_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut out = std::collections::HashMap::new();
        for row in rows {
            let (id, gen): (String, i64) = row?;
            out.insert(id, gen);
        }
        Ok(out)
    }

    /// Filters `device_ids` to those owned by `user_id` with `revoked_at IS NULL`.
    pub fn filter_active_user_devices(
        &self,
        user_id: &str,
        device_ids: &[String],
    ) -> Result<Vec<String>, StoreError> {
        let active: std::collections::HashSet<String> = self
            .list_user_devices(user_id)?
            .into_iter()
            .map(|d| d.id)
            .collect();
        Ok(device_ids
            .iter()
            .filter(|id| active.contains(id.as_str()))
            .cloned()
            .collect())
    }

    /// Inserts a new refresh token (stored as SHA-256 hash).
    pub fn create_refresh_token(
        &self,
        raw_token: &str,
        record: &RefreshTokenRecord,
        ttl_secs: i64,
    ) -> Result<(), StoreError> {
        let token_hash = sha256_hex(raw_token);
        let family_id = Uuid::new_v4().to_string();
        let allowed_roots_json = serde_json::to_string(&record.allowed_roots)?;
        let allowed_devices_json = serde_json::to_string(&record.allowed_devices)?;
        let allowed_device_gens_json = serde_json::to_string(&record.allowed_device_gens)?;
        let expires_at = now_unix_secs() + ttl_secs;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO oauth_refresh_tokens
             (token_hash, family_id, client_id, user_id, device_id, allowed_devices_json, allowed_device_gens_json, scope, allowed_roots_json, expires_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
            params![
                token_hash,
                family_id,
                record.client_id,
                record.user_id,
                record.device_id,
                allowed_devices_json,
                allowed_device_gens_json,
                record.scope,
                allowed_roots_json,
                expires_at
            ],
        )?;
        Ok(())
    }

    /// Atomically revokes the presented refresh token and issues a rotated replacement.
    pub fn rotate_refresh_token(
        &self,
        old_raw_token: &str,
        new_raw_token: &str,
        expected_client_id: &str,
        ttl_secs: i64,
    ) -> Result<RefreshTokenRecord, StoreError> {
        let old_hash = sha256_hex(old_raw_token);
        let new_hash = sha256_hex(new_raw_token);
        let now = now_unix_secs();

        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;

        let existing: Option<(String, Option<i64>, i64)> = tx
            .query_row(
                "SELECT family_id, revoked_at, expires_at
                 FROM oauth_refresh_tokens
                 WHERE token_hash = ?1 AND client_id = ?2",
                params![old_hash, expected_client_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((family_id, revoked_at, expires_at)) = existing else {
            return Err(StoreError::InvalidCredential);
        };
        let family = if family_id.is_empty() {
            old_hash.clone()
        } else {
            family_id
        };
        if revoked_at.is_some() {
            tx.execute(
                "UPDATE oauth_refresh_tokens
                 SET revoked_at = ?1
                 WHERE family_id = ?2 AND revoked_at IS NULL",
                params![now, family],
            )?;
            tx.commit()?;
            return Err(StoreError::InvalidCredential);
        }
        if expires_at <= now {
            return Err(StoreError::InvalidCredential);
        }

        let updated = tx.execute(
            "UPDATE oauth_refresh_tokens
             SET revoked_at = ?1
             WHERE token_hash = ?2
               AND revoked_at IS NULL
               AND expires_at > ?1
               AND client_id = ?3",
            params![now, old_hash, expected_client_id],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidCredential);
        }

        let row: (String, String, String, String, String, String, String) = tx.query_row(
            "SELECT client_id, user_id, device_id, allowed_devices_json, allowed_device_gens_json, scope, allowed_roots_json
             FROM oauth_refresh_tokens WHERE token_hash = ?1",
            params![old_hash],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )?;

        tx.execute(
            "INSERT INTO oauth_refresh_tokens
             (token_hash, family_id, client_id, user_id, device_id, allowed_devices_json, allowed_device_gens_json, scope, allowed_roots_json, expires_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
            params![
                new_hash,
                family,
                row.0,
                row.1,
                row.2,
                row.3,
                row.4,
                row.5,
                row.6,
                now + ttl_secs
            ],
        )?;
        tx.commit()?;

        let allowed_devices: Vec<String> = serde_json::from_str(&row.3)?;
        let allowed_device_gens: Vec<(String, i64)> = serde_json::from_str(&row.4)?;
        let allowed_roots: Vec<String> = serde_json::from_str(&row.6)?;
        Ok(RefreshTokenRecord {
            client_id: row.0,
            user_id: row.1,
            device_id: row.2,
            allowed_devices,
            allowed_device_gens,
            scope: row.5,
            allowed_roots,
        })
    }

    /// Deletes expired rows from `oauth_auth_codes`, `pending_device_pairings`, and
    /// `oauth_refresh_tokens`, unreferenced `oauth_clients` older than 90 days,
    /// and devices revoked more than 30 days ago, returning the total number of deleted rows.
    pub fn prune_expired(&self, now: i64) -> Result<u64, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut deleted = 0usize;
        deleted += conn.execute(
            "DELETE FROM oauth_auth_codes WHERE expires_at <= ?1",
            params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM pending_device_pairings WHERE expires_at <= ?1",
            params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM oauth_refresh_tokens WHERE expires_at <= ?1",
            params![now],
        )?;
        let cutoff = now.saturating_sub(90 * 86_400);
        deleted += conn.execute(
            "DELETE FROM oauth_clients
             WHERE created_at <= ?1
               AND NOT EXISTS (SELECT 1 FROM oauth_auth_codes c WHERE c.client_id = oauth_clients.client_id)
               AND NOT EXISTS (SELECT 1 FROM oauth_refresh_tokens t WHERE t.client_id = oauth_clients.client_id)",
            params![cutoff],
        )?;
        let device_cutoff = now.saturating_sub(30 * 86_400);
        deleted += conn.execute(
            "DELETE FROM devices WHERE revoked_at IS NOT NULL AND revoked_at <= ?1",
            params![device_cutoff],
        )?;
        let login_cutoff = now.saturating_sub(86_400);
        deleted += conn.execute(
            "DELETE FROM login_attempts WHERE updated_at <= ?1",
            params![login_cutoff],
        )?;
        Ok(deleted as u64)
    }

    /// Returns the remaining lockout duration in seconds for `key` at `now`, or `0` if not locked.
    pub fn login_lock_remaining(&self, key: &str, now: i64) -> Result<i64, StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let locked_until: Option<i64> = conn
            .query_row(
                "SELECT locked_until FROM login_attempts WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(locked_until.map(|until| (until - now).max(0)).unwrap_or(0))
    }

    /// Records a failed login attempt for `key` at `now` and returns the remaining lockout seconds.
    pub fn record_login_failure(&self, key: &str, now: i64) -> Result<i64, StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let existing: Option<(i64, i64)> = tx
            .query_row(
                "SELECT failures, locked_until FROM login_attempts WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (failures, prev_locked_until) = existing.unwrap_or((0, 0));
        let new_failures = failures + 1;
        let locked_until = if new_failures >= MAX_LOGIN_FAILURES {
            let exp = (new_failures - MAX_LOGIN_FAILURES).clamp(0, 10) as u32;
            let lock = LOCKOUT_BASE_SECS
                .saturating_mul(1_i64 << exp)
                .min(LOCKOUT_MAX_SECS);
            now + lock
        } else {
            prev_locked_until
        };
        tx.execute(
            "INSERT INTO login_attempts (key, failures, locked_until, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(key) DO UPDATE SET
                 failures = excluded.failures,
                 locked_until = excluded.locked_until,
                 updated_at = excluded.updated_at",
            params![key, new_failures, locked_until, now],
        )?;
        tx.commit()?;
        Ok((locked_until - now).max(0))
    }

    /// Clears recorded login failures for `key`.
    pub fn clear_login_failures(&self, key: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM login_attempts WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Consumes a TOTP time step monotonically so each code can be used at most once.
    pub fn consume_totp_step(&self, step: i64) -> Result<bool, StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let last: i64 = tx
            .query_row(
                "SELECT last_step FROM admin_totp_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(i64::MIN);
        if step <= last {
            tx.commit()?;
            return Ok(false);
        }
        tx.execute(
            "INSERT OR REPLACE INTO admin_totp_state (id, last_step) VALUES (1, ?1)",
            params![step],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Appends a tamper-evident audit event to `audit_log`, chained to the previous entry hash.
    pub fn append_audit_event(
        &self,
        actor: &str,
        action: &str,
        target: &str,
    ) -> Result<i64, StoreError> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let prev_hash: String = tx
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "genesis".to_owned());
        let now = now_unix_secs();
        let entry_hash = sha256_hex(&format!("{prev_hash}|{now}|{actor}|{action}|{target}"));
        tx.execute(
            "INSERT INTO audit_log (created_at, actor, action, target, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![now, actor, action, target, prev_hash, entry_hash],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    /// Verifies the integrity of the `audit_log` hash chain and returns `(row_count, valid)`.
    pub fn verify_audit_chain(&self) -> Result<(u64, bool), StoreError> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, created_at, actor, action, target, prev_hash, entry_hash
             FROM audit_log
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;

        let mut count = 0_u64;
        let mut valid = true;
        let mut expected_prev = "genesis".to_owned();
        for row in rows {
            let (_id, created_at, actor, action, target, prev_hash, entry_hash) = row?;
            count += 1;
            let recomputed = sha256_hex(&format!(
                "{prev_hash}|{created_at}|{actor}|{action}|{target}"
            ));
            if prev_hash != expected_prev || recomputed != entry_hash {
                valid = false;
            }
            expected_prev = entry_hash;
        }
        Ok((count, valid))
    }

    /// Returns the most recent `audit_log` entries, newest first.
    pub fn recent_audit_events(&self, limit: i64) -> Result<Vec<AuditEventRecord>, StoreError> {
        let limit = limit.clamp(1, 500);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, created_at, actor, action, target, entry_hash
             FROM audit_log
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(AuditEventRecord {
                id: r.get(0)?,
                created_at: r.get(1)?,
                actor: r.get(2)?,
                action: r.get(3)?,
                target: r.get(4)?,
                entry_hash: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

/// Computes lowercase hex SHA-256 digest.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn next_device_oauth_gen(conn: &Connection) -> Result<i64, StoreError> {
    conn.execute(
        "UPDATE oauth_counters SET val = val + 1 WHERE name = 'device_oauth_gen'",
        [],
    )?;
    let val: i64 = conn.query_row(
        "SELECT val FROM oauth_counters WHERE name = 'device_oauth_gen'",
        [],
        |r| r.get(0),
    )?;
    Ok(val)
}

fn ensure_table_column(
    conn: &Connection,
    table: &str,
    column: &str,
    alter_sql: &str,
) -> Result<(), StoreError> {
    let mut has_col = false;
    {
        let pragma = format!("PRAGMA table_info({table})");
        let mut stmt = conn.prepare(&pragma)?;
        let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for col in cols.flatten() {
            if col == column {
                has_col = true;
                break;
            }
        }
    }
    if !has_col {
        conn.execute(alter_sql, [])?;
    }
    Ok(())
}

/// Hashes a password using Argon2id with a random salt.
pub fn hash_password(password: &str) -> Result<String, StoreError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|err| StoreError::PasswordHash(err.to_string()))
}

/// Verifies a password against an Argon2 PHC hash string.
pub fn verify_password(password: &str, phc_hash: &str) -> Result<bool, StoreError> {
    let parsed =
        PasswordHash::new(phc_hash).map_err(|err| StoreError::PasswordHash(err.to_string()))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn day_utc_from_unix(secs: i64) -> String {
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
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_device_and_single_use_code_work() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("relay.db")).expect("open");

        let user = store
            .create_user("alice@example.com", "strong-pass-123")
            .expect("create user");
        let authed = store
            .authenticate_user("ALICE@example.com", "strong-pass-123")
            .expect("auth ok");
        assert_eq!(authed.id, user.id);
        assert!(store
            .authenticate_user("alice@example.com", "wrong")
            .is_err());

        store
            .register_device("dev-1", &user.id, "Workstation", "raw-dev-secret")
            .expect("register device");
        let dev = store
            .verify_device_token("dev-1", "raw-dev-secret")
            .expect("verify device");
        assert_eq!(dev.user_id, user.id);
        assert!(store.verify_device_token("dev-1", "bad-secret").is_err());

        let client = OAuthClientRecord {
            client_id: "client-1".to_owned(),
            client_name: "Test Client".to_owned(),
            redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
        };
        store.insert_oauth_client(&client).expect("insert client");

        store
            .create_auth_code(AuthCodeInput {
                raw_code: "code-123".to_owned(),
                client_id: "client-1".to_owned(),
                user_id: user.id.clone(),
                device_id: "dev-1".to_owned(),
                allowed_devices: vec![],
                allowed_device_gens: vec![],
                scope: "mcp:read".to_owned(),
                allowed_roots: vec!["repo-a".to_owned()],
                code_challenge: "challenge".to_owned(),
                redirect_uri: "https://claude.ai/api/mcp/auth_callback".to_owned(),
                ttl_secs: 60,
            })
            .expect("create code");

        // Mismatched redirect_uri must fail without consuming.
        assert!(store
            .consume_auth_code("code-123", "client-1", "https://evil.example/cb")
            .is_err());

        // First valid consumption succeeds; second replay fails.
        let consumed = store
            .consume_auth_code(
                "code-123",
                "client-1",
                "https://claude.ai/api/mcp/auth_callback",
            )
            .expect("consume");
        assert_eq!(consumed.device_id, "dev-1");
        assert!(store
            .consume_auth_code(
                "code-123",
                "client-1",
                "https://claude.ai/api/mcp/auth_callback",
            )
            .is_err());
    }

    #[test]
    fn refresh_token_rotation_revokes_old_token() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("relay.db")).expect("open");
        let user = store.create_user("bob@example.com", "pw").expect("user");
        store
            .register_device("dev-b", &user.id, "Laptop", "tok-b")
            .expect("dev");
        store
            .insert_oauth_client(&OAuthClientRecord {
                client_id: "cli-b".to_owned(),
                client_name: "CLI B".to_owned(),
                redirect_uris: vec![
                    "https://chatgpt.com/connector_platform_oauth_redirect".to_owned()
                ],
            })
            .expect("client");

        store
            .create_refresh_token(
                "rt-1",
                &RefreshTokenRecord {
                    client_id: "cli-b".to_owned(),
                    user_id: user.id.clone(),
                    device_id: "dev-b".to_owned(),
                    allowed_devices: vec![],
                    allowed_device_gens: vec![],
                    scope: "mcp:read".to_owned(),
                    allowed_roots: vec![],
                },
                3600,
            )
            .expect("create rt");

        let rotated = store
            .rotate_refresh_token("rt-1", "rt-2", "cli-b", 3600)
            .expect("rotate 1");
        assert_eq!(rotated.user_id, user.id);

        // Reusing rt-1 must fail and revoke the whole token family.
        assert!(store
            .rotate_refresh_token("rt-1", "rt-3", "cli-b", 3600)
            .is_err());
        // rt-2 belongs to the revoked family so it must fail too.
        assert!(store
            .rotate_refresh_token("rt-2", "rt-4", "cli-b", 3600)
            .is_err());
        // A fresh refresh token (new family) can still rotate.
        store
            .create_refresh_token(
                "rt-5",
                &RefreshTokenRecord {
                    client_id: "cli-b".to_owned(),
                    user_id: user.id.clone(),
                    device_id: "dev-b".to_owned(),
                    allowed_devices: vec![],
                    allowed_device_gens: vec![],
                    scope: "mcp:read".to_owned(),
                    allowed_roots: vec![],
                },
                3600,
            )
            .expect("create fresh rt");
        assert!(store
            .rotate_refresh_token("rt-5", "rt-6", "cli-b", 3600)
            .is_ok());
    }

    #[test]
    fn beta_invite_atomic_consumption_and_email_collision_rollback() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("relay.db")).expect("open");

        store
            .create_beta_invite("inv-alpha", "batch-1", 1, Some(7))
            .expect("create invite");
        let u1 = store
            .register_user_with_invite("inv-alpha", "First@Example.com", "strongpass123")
            .expect("first signup");
        assert_eq!(u1.email, "first@example.com");

        // Second signup with max_uses=1 must fail.
        assert!(store
            .register_user_with_invite("inv-alpha", "second@example.com", "strongpass123")
            .is_err());

        // Email collision rollback must not consume invite use count.
        store
            .create_beta_invite("inv-beta", "batch-2", 1, Some(7))
            .expect("create invite 2");
        assert!(store
            .register_user_with_invite("inv-beta", "first@example.com", "strongpass123")
            .is_err());
        assert!(store
            .register_user_with_invite("inv-beta", "new@example.com", "strongpass123")
            .is_ok());
    }

    #[test]
    fn admin_stats_and_usage_frequency_work() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("relay.db")).expect("open");

        let user = store
            .create_user("owner@meldkin.dev", "strongpass123")
            .expect("user");
        store
            .register_device("dev-1", &user.id, "Workstation", "tok-1")
            .expect("dev");
        store
            .create_beta_invite("inv-admin", "batch-1", 5, Some(14))
            .expect("invite");

        store
            .record_mcp_usage(&user.id, UsageOutcome::Ok)
            .expect("ok 1");
        store
            .record_mcp_usage(&user.id, UsageOutcome::Ok)
            .expect("ok 2");
        store
            .record_mcp_usage(&user.id, UsageOutcome::Offline)
            .expect("offline");
        store
            .record_mcp_usage(&user.id, UsageOutcome::RateLimited)
            .expect("rate_limited");

        let stats = store
            .load_admin_stats(&[(user.id.clone(), "dev-1".to_owned())])
            .expect("stats");
        assert_eq!(stats.total_users, 1);
        assert_eq!(stats.total_devices, 1);
        assert_eq!(stats.online_devices, 1);
        assert_eq!(stats.dau_today, 1);
        assert_eq!(stats.wau_7d, 1);
        assert_eq!(stats.requests_today, 4);
        assert_eq!(stats.requests_7d, 4);
        assert_eq!(stats.invites.len(), 1);
        assert_eq!(stats.user_usage_7d.len(), 1);
        assert_eq!(stats.user_usage_7d[0].ok_count_7d, 2);
        assert_eq!(stats.user_usage_7d[0].offline_count_7d, 1);
        assert_eq!(stats.user_usage_7d[0].rate_limited_count_7d, 1);
        assert_eq!(stats.new_feedback_count, 0);
    }

    #[test]
    fn feedback_quota_dedupe_and_admin_lifecycle_work() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("fb.db")).expect("open");
        let user = store
            .create_user("fb@meldkin.dev", "strongpass123")
            .expect("user");

        let make_input = |i: usize, hash: &str| NewFeedbackInput {
            user_id: Some(user.id.clone()),
            device_id: Some("dev-1".to_owned()),
            ip_hash: "ip-hash-1".to_owned(),
            category: "feature".to_owned(),
            title: format!("Feature request {i}"),
            message: format!("Detailed description for item {i}"),
            content_hash: hash.to_owned(),
            app_version: "0.1.4".to_owned(),
            os: "windows".to_owned(),
        };

        let FeedbackSubmitOutcome::Created(id1) = store
            .submit_feedback_atomic(&make_input(1, "hash-1"))
            .expect("submit 1")
        else {
            panic!("expected Created");
        };

        // Duplicate content hash within 24h is rejected.
        assert_eq!(
            store
                .submit_feedback_atomic(&make_input(1, "hash-1"))
                .expect("dup"),
            FeedbackSubmitOutcome::Duplicate
        );

        // Authenticated user quota is 5 items per 24h.
        for i in 2..=5 {
            assert!(matches!(
                store
                    .submit_feedback_atomic(&make_input(i, &format!("hash-{i}")))
                    .expect("submit"),
                FeedbackSubmitOutcome::Created(_)
            ));
        }
        assert_eq!(
            store
                .submit_feedback_atomic(&make_input(6, "hash-6"))
                .expect("quota"),
            FeedbackSubmitOutcome::QuotaExceeded
        );

        // Upgrading user to `unlimited` bypasses the 24h feedback quota.
        assert!(store.set_user_plan(&user.id, "unlimited").expect("upgrade"));
        assert!(store.is_user_unlimited(&user.id).expect("is unlimited"));
        assert!(matches!(
            store
                .submit_feedback_atomic(&make_input(6, "hash-6"))
                .expect("unlimited submit"),
            FeedbackSubmitOutcome::Created(_)
        ));

        let stats = store.load_admin_stats(&[]).expect("stats");
        assert_eq!(stats.new_feedback_count, 6);
        assert_eq!(stats.feedback_items.len(), 6);
        assert_eq!(
            stats.feedback_items[0].user_email.as_deref(),
            Some("fb@meldkin.dev")
        );

        assert!(store.update_feedback_status(&id1, "resolved").expect("upd"));
        let stats2 = store.load_admin_stats(&[]).expect("stats2");
        assert_eq!(stats2.new_feedback_count, 5);

        assert!(store.delete_feedback(&id1).expect("del"));
        let stats3 = store.load_admin_stats(&[]).expect("stats3");
        assert_eq!(stats3.feedback_items.len(), 5);
    }

    #[test]
    fn migrates_legacy_users_table_without_plan_column() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("legacy.db");
        {
            let raw_conn = Connection::open(&db_path).expect("raw open");
            raw_conn
                .execute_batch(
                    "CREATE TABLE users (
                        id TEXT PRIMARY KEY,
                        email TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        created_at INTEGER NOT NULL
                    );
                    INSERT INTO users (id, email, password_hash, created_at)
                    VALUES ('u-legacy', 'legacy@meldkin.dev', 'hash', 1000);",
                )
                .expect("seed legacy table");
        }

        let store = SqliteStore::open(&db_path).expect("migrate open");
        assert!(!store
            .is_user_unlimited("u-legacy")
            .expect("default free after migration"));
        assert!(store
            .set_user_plan("u-legacy", "unlimited")
            .expect("upgrade migrated user"));
        assert!(store.is_user_unlimited("u-legacy").expect("now unlimited"));
        assert!(!store
            .set_user_plan("missing-user", "unlimited")
            .expect("missing user returns false"));
    }

    #[test]
    fn prune_expired_deletes_expired_codes_pairings_and_refresh_tokens() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("prune.db");
        let store = SqliteStore::open(&db_path).expect("open");

        let user = store
            .create_user("prune@meldkin.dev", "strongpass123")
            .expect("user");
        store
            .register_device("dev-prune", &user.id, "Desktop", "tok-prune")
            .expect("device");
        store
            .insert_oauth_client(&OAuthClientRecord {
                client_id: "cli-prune".to_owned(),
                client_name: "Prune CLI".to_owned(),
                redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
            })
            .expect("client");

        let raw_conn = Connection::open(&db_path).expect("raw open");
        raw_conn
            .execute(
                "INSERT INTO oauth_auth_codes
                 (code_hash, client_id, user_id, device_id, scope, allowed_roots_json, code_challenge, redirect_uri, expires_at)
                 VALUES ('expired-code', 'cli-prune', ?1, 'dev-prune', 'mcp:read', '[]', 'chal', 'https://claude.ai/api/mcp/auth_callback', 1000)",
                params![user.id],
            )
            .expect("insert expired auth code");
        raw_conn
            .execute(
                "INSERT INTO pending_device_pairings
                 (pair_id, device_id, user_id, device_name, new_token_hash, expires_at, created_at)
                 VALUES ('expired-pair', 'dev-prune', ?1, 'Desktop', 'hash', 1000, 900)",
                params![user.id],
            )
            .expect("insert expired pairing");
        raw_conn
            .execute(
                "INSERT INTO oauth_refresh_tokens
                 (token_hash, client_id, user_id, device_id, scope, allowed_roots_json, expires_at)
                 VALUES ('expired-rt', 'cli-prune', ?1, 'dev-prune', 'mcp:read', '[]', 1000)",
                params![user.id],
            )
            .expect("insert expired refresh token");

        assert_eq!(store.prune_expired(2000).expect("first prune"), 3);
        assert_eq!(store.prune_expired(2000).expect("second prune"), 0);
    }

    #[test]
    fn prune_expired_removes_only_old_unreferenced_oauth_clients() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("prune_clients.db");
        let store = SqliteStore::open(&db_path).expect("open");

        let user = store
            .create_user("clients@meldkin.dev", "strongpass123")
            .expect("user");
        store
            .register_device("dev-clients", &user.id, "Desktop", "tok-clients")
            .expect("device");

        store
            .insert_oauth_client(&OAuthClientRecord {
                client_id: "client-old-unused".to_owned(),
                client_name: "Unused Client".to_owned(),
                redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
            })
            .expect("insert client 1");
        store
            .insert_oauth_client(&OAuthClientRecord {
                client_id: "client-old-referenced".to_owned(),
                client_name: "Referenced Client".to_owned(),
                redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
            })
            .expect("insert client 2");

        let raw_conn = Connection::open(&db_path).expect("raw open");
        raw_conn
            .execute("UPDATE oauth_clients SET created_at = 1000", [])
            .expect("backdate clients");
        raw_conn
            .execute(
                "INSERT INTO oauth_auth_codes
                 (code_hash, client_id, user_id, device_id, scope, allowed_roots_json, code_challenge, redirect_uri, expires_at)
                 VALUES ('active-code', 'client-old-referenced', ?1, 'dev-clients', 'mcp:read', '[]', 'chal', 'https://claude.ai/api/mcp/auth_callback', 99999999)",
                params![user.id],
            )
            .expect("insert active auth code");

        assert_eq!(store.prune_expired(10_000_000).expect("prune clients"), 1);

        let unused_count: i64 = raw_conn
            .query_row(
                "SELECT COUNT(*) FROM oauth_clients WHERE client_id = 'client-old-unused'",
                [],
                |r| r.get(0),
            )
            .expect("query unused client");
        let referenced_count: i64 = raw_conn
            .query_row(
                "SELECT COUNT(*) FROM oauth_clients WHERE client_id = 'client-old-referenced'",
                [],
                |r| r.get(0),
            )
            .expect("query referenced client");

        assert_eq!(unused_count, 0);
        assert_eq!(referenced_count, 1);
    }

    #[test]
    fn prune_expired_deletes_old_revoked_devices_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("prune_devices.db");
        let store = SqliteStore::open(&db_path).expect("open");

        let user = store
            .create_user("devices@meldkin.dev", "strongpass123")
            .expect("user");
        store
            .register_device("dev-old", &user.id, "Old Device", "tok-old")
            .expect("register old device");
        store
            .register_device("dev-recent", &user.id, "Recent Device", "tok-recent")
            .expect("register recent device");

        assert!(store
            .revoke_device(&user.id, "dev-old")
            .expect("revoke old"));
        assert!(store
            .revoke_device(&user.id, "dev-recent")
            .expect("revoke recent"));

        let raw_conn = Connection::open(&db_path).expect("raw open");
        raw_conn
            .execute(
                "UPDATE devices SET revoked_at = 1000 WHERE id = 'dev-old'",
                [],
            )
            .expect("backdate old revoked_at");

        assert_eq!(
            store.prune_expired(now_unix_secs()).expect("prune devices"),
            1
        );

        let old_count: i64 = raw_conn
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE id = 'dev-old'",
                [],
                |r| r.get(0),
            )
            .expect("query old device");
        let recent_count: i64 = raw_conn
            .query_row(
                "SELECT COUNT(*) FROM devices WHERE id = 'dev-recent'",
                [],
                |r| r.get(0),
            )
            .expect("query recent device");

        assert_eq!(old_count, 0);
        assert_eq!(recent_count, 1);
    }

    #[test]
    fn password_change_bumps_session_generation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("sess_gen.db")).expect("open");
        let user = store
            .create_user("gen@meldkin.dev", "initial-pass-123")
            .expect("create user");
        assert_eq!(store.user_session_gen(&user.id).expect("gen 1"), Some(1));

        store
            .change_user_password(&user.id, "initial-pass-123", "second-pass-123")
            .expect("change password");
        assert_eq!(store.user_session_gen(&user.id).expect("gen 2"), Some(2));

        let email = store
            .set_user_password(&user.id, "third-pass-123")
            .expect("set password");
        assert_eq!(email.as_deref(), Some("gen@meldkin.dev"));
        assert_eq!(store.user_session_gen(&user.id).expect("gen 3"), Some(3));
    }

    #[test]
    fn refresh_token_reuse_revokes_family() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("rt_family.db")).expect("open");
        let user = store
            .create_user("rt@meldkin.dev", "strongpass123")
            .expect("user");
        store
            .register_device("dev-rt", &user.id, "Desktop", "tok-rt")
            .expect("device");
        store
            .insert_oauth_client(&OAuthClientRecord {
                client_id: "cli-rt".to_owned(),
                client_name: "RT Client".to_owned(),
                redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".to_owned()],
            })
            .expect("client");

        let record = RefreshTokenRecord {
            client_id: "cli-rt".to_owned(),
            user_id: user.id.clone(),
            device_id: "dev-rt".to_owned(),
            allowed_devices: vec!["dev-rt".to_owned()],
            allowed_device_gens: vec![("dev-rt".to_owned(), 1)],
            scope: "mcp:read".to_owned(),
            allowed_roots: vec![],
        };
        store
            .create_refresh_token("raw-tok-1", &record, 3600)
            .expect("create rt");

        store
            .rotate_refresh_token("raw-tok-1", "raw-tok-2", "cli-rt", 3600)
            .expect("first rotation");

        let replay = store.rotate_refresh_token("raw-tok-1", "raw-tok-3", "cli-rt", 3600);
        assert!(matches!(replay, Err(StoreError::InvalidCredential)));

        let after_revoke = store.rotate_refresh_token("raw-tok-2", "raw-tok-4", "cli-rt", 3600);
        assert!(matches!(after_revoke, Err(StoreError::InvalidCredential)));
    }

    #[test]
    fn usage_counters_coalesce_and_flush() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("usage_flush.db");
        let store = SqliteStore::open(&db_path).expect("open");
        let user = store
            .create_user("usage@meldkin.dev", "strongpass123")
            .expect("create user");

        for _ in 0..3 {
            store
                .record_mcp_usage(&user.id, UsageOutcome::Ok)
                .expect("ok");
        }
        for _ in 0..2 {
            store
                .record_mcp_usage(&user.id, UsageOutcome::Offline)
                .expect("offline");
        }
        store
            .record_mcp_usage(&user.id, UsageOutcome::RateLimited)
            .expect("rate_limited");
        store
            .record_mcp_usage(&user.id, UsageOutcome::Error)
            .expect("error");

        let raw_conn = Connection::open(&db_path).expect("raw open");
        let pre_flush_rows: i64 = raw_conn
            .query_row(
                "SELECT COUNT(*) FROM mcp_usage_daily WHERE user_id = ?1",
                params![user.id],
                |r| r.get(0),
            )
            .expect("query pre-flush");
        assert_eq!(pre_flush_rows, 0);

        let flushed = store.flush_usage().expect("first flush");
        assert!(flushed >= 1);

        let (ok_count, offline_count, rate_limited_count, error_count): (i64, i64, i64, i64) =
            raw_conn
                .query_row(
                    "SELECT ok_count, offline_count, rate_limited_count, error_count
                     FROM mcp_usage_daily WHERE user_id = ?1",
                    params![user.id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .expect("query post-flush");
        assert_eq!(ok_count, 3);
        assert_eq!(offline_count, 2);
        assert_eq!(rate_limited_count, 1);
        assert_eq!(error_count, 1);

        assert_eq!(store.flush_usage().expect("second flush"), 0);
    }

    #[test]
    fn login_lockout_after_five_failures_and_clear() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("lockout.db")).expect("open");
        let key = "login:127.0.0.1|user@example.com";
        let now = 1_000_000;

        for _ in 0..4 {
            assert_eq!(store.record_login_failure(key, now).expect("fail"), 0);
        }
        assert_eq!(store.login_lock_remaining(key, now).expect("rem"), 0);

        let fifth = store.record_login_failure(key, now).expect("5th fail");
        assert!(fifth > 0);
        assert!(store.login_lock_remaining(key, now).expect("locked") > 0);

        store.clear_login_failures(key).expect("clear");
        assert_eq!(store.login_lock_remaining(key, now).expect("cleared"), 0);
    }

    #[test]
    fn prune_expired_deletes_old_login_attempts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("prune_login.db")).expect("open");

        store
            .record_login_failure("login:old", 1_000)
            .expect("record old");
        store
            .record_login_failure("login:recent", 100_000)
            .expect("record recent");

        // Cutoff at now=100_000 is 100_000 - 86_400 = 13_600, so only login:old is pruned.
        assert_eq!(store.prune_expired(100_000).expect("prune"), 1);
        assert_eq!(store.prune_expired(100_000).expect("prune again"), 0);
    }

    #[test]
    fn audit_chain_append_and_verify() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("audit.db")).expect("open");

        store
            .append_audit_event("user-1", "account.login", "")
            .expect("append 1");
        store
            .append_audit_event("user-1", "device.revoke", "dev-1")
            .expect("append 2");
        store
            .append_audit_event("admin", "admin.user_plan", "user-1")
            .expect("append 3");

        assert_eq!(store.verify_audit_chain().expect("verify valid"), (3, true));

        {
            let conn = store.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.execute("UPDATE audit_log SET action = 'tampered' WHERE id = 2", [])
                .expect("tamper row 2");
        }

        assert_eq!(
            store.verify_audit_chain().expect("verify tampered"),
            (3, false)
        );
    }

    #[test]
    fn audit_chain_ignores_nothing_on_empty_store() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("audit_empty.db")).expect("open");

        assert_eq!(store.verify_audit_chain().expect("verify empty"), (0, true));
    }

    #[test]
    fn recent_audit_events_returns_newest_first() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("audit_recent.db")).expect("open");

        let id1 = store
            .append_audit_event("user-1", "account.login", "")
            .expect("append 1");
        let id2 = store
            .append_audit_event("user-1", "device.revoke", "dev-1")
            .expect("append 2");
        let id3 = store
            .append_audit_event("admin", "admin.user_plan", "user-1")
            .expect("append 3");
        assert_eq!((id1, id2, id3), (1, 2, 3));

        let events = store.recent_audit_events(2).expect("recent 2");
        assert_eq!(events.len(), 2);

        assert_eq!(events[0].id, 3);
        assert_eq!(events[0].actor, "admin");
        assert_eq!(events[0].action, "admin.user_plan");
        assert_eq!(events[0].target, "user-1");
        assert_eq!(events[0].entry_hash.len(), 64);

        assert_eq!(events[1].id, 2);
        assert_eq!(events[1].actor, "user-1");
        assert_eq!(events[1].action, "device.revoke");
        assert_eq!(events[1].target, "dev-1");
        assert_eq!(events[1].entry_hash.len(), 64);
    }

    #[test]
    fn consume_totp_step_rejects_replay() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SqliteStore::open(&tmp.path().join("totp_step.db")).expect("open");

        assert!(store.consume_totp_step(100).expect("step 100"));
        assert!(!store.consume_totp_step(100).expect("replay 100"));
        assert!(!store.consume_totp_step(99).expect("older step 99"));
        assert!(store.consume_totp_step(101).expect("newer step 101"));
    }
}
