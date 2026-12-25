//! SQLite persistence (`users`, `devices`, `oauth_clients`, `oauth_auth_codes`, `oauth_refresh_tokens`).

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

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
    pub scope: String,
    pub allowed_roots: Vec<String>,
}

/// Thread-safe SQLite store for `meldkin-relay`.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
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
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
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
                scope TEXT NOT NULL,
                allowed_roots_json TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                token_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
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
            "#,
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
        let affected = tx.execute(
            "UPDATE devices SET revoked_at = ?1
             WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
            params![now, device_id, user_id],
        )?;
        if affected > 0 {
            tx.execute(
                "UPDATE oauth_refresh_tokens SET revoked_at = ?1
                 WHERE device_id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
                params![now, device_id, user_id],
            )?;
        }
        tx.commit()?;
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
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO devices (id, user_id, name, token_hash, revoked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            params![device_id, user_id, name, token_hash, now],
        )?;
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
        let expires_at = now_unix_secs() + input.ttl_secs;

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO oauth_auth_codes
             (code_hash, client_id, user_id, device_id, scope, allowed_roots_json, code_challenge, redirect_uri, expires_at, used_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
            params![
                code_hash,
                input.client_id,
                input.user_id,
                input.device_id,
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

        let row: (String, String, String, String, String, String, String) = tx.query_row(
            "SELECT client_id, user_id, device_id, scope, allowed_roots_json, code_challenge, redirect_uri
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
                ))
            },
        )?;
        tx.commit()?;

        let allowed_roots: Vec<String> = serde_json::from_str(&row.4)?;
        Ok(AuthCodeRecord {
            client_id: row.0,
            user_id: row.1,
            device_id: row.2,
            scope: row.3,
            allowed_roots,
            code_challenge: row.5,
            redirect_uri: row.6,
        })
    }

    /// Inserts a new refresh token (stored as SHA-256 hash).
    pub fn create_refresh_token(
        &self,
        raw_token: &str,
        record: &RefreshTokenRecord,
        ttl_secs: i64,
    ) -> Result<(), StoreError> {
        let token_hash = sha256_hex(raw_token);
        let allowed_roots_json = serde_json::to_string(&record.allowed_roots)?;
        let expires_at = now_unix_secs() + ttl_secs;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO oauth_refresh_tokens
             (token_hash, client_id, user_id, device_id, scope, allowed_roots_json, expires_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
            params![
                token_hash,
                record.client_id,
                record.user_id,
                record.device_id,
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

        let row: (String, String, String, String, String) = tx.query_row(
            "SELECT client_id, user_id, device_id, scope, allowed_roots_json
             FROM oauth_refresh_tokens WHERE token_hash = ?1",
            params![old_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;

        tx.execute(
            "INSERT INTO oauth_refresh_tokens
             (token_hash, client_id, user_id, device_id, scope, allowed_roots_json, expires_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
            params![
                new_hash,
                row.0,
                row.1,
                row.2,
                row.3,
                row.4,
                now + ttl_secs
            ],
        )?;
        tx.commit()?;

        let allowed_roots: Vec<String> = serde_json::from_str(&row.4)?;
        Ok(RefreshTokenRecord {
            client_id: row.0,
            user_id: row.1,
            device_id: row.2,
            scope: row.3,
            allowed_roots,
        })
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

        // Reusing rt-1 must fail.
        assert!(store
            .rotate_refresh_token("rt-1", "rt-3", "cli-b", 3600)
            .is_err());
        // Using rt-2 succeeds.
        assert!(store
            .rotate_refresh_token("rt-2", "rt-4", "cli-b", 3600)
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
}
