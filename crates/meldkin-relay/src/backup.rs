//! Encrypted SQLite database backup and restore using AES-256-GCM.

use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use rusqlite::Connection;
use zeroize::Zeroize;

/// Environment variable holding the base64-encoded 32-byte backup encryption key.
pub const BACKUP_KEY_ENV: &str = "MELDKIN_BACKUP_KEY";

const MAGIC: &[u8; 5] = b"MKBK1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Errors returned by backup and restore operations.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("{0}")]
    InvalidKey(String),
    #[error("{0}")]
    InvalidFormat(String),
    #[error("backup authentication failed")]
    Authentication,
    #[error("{0}")]
    Unsupported(String),
}

/// Decodes a base64-encoded 32-byte AES-256-GCM backup key.
pub fn decode_backup_key(raw: &str) -> Result<[u8; 32], BackupError> {
    let decoded = STANDARD
        .decode(raw.trim())
        .map_err(|err| BackupError::InvalidKey(format!("invalid base64 backup key: {err}")))?;
    if decoded.len() != 32 {
        return Err(BackupError::InvalidKey(format!(
            "backup key must decode to 32 bytes, got {}",
            decoded.len()
        )));
    }
    let key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| BackupError::InvalidKey("invalid backup key length".to_owned()))?;
    Ok(key)
}

/// Creates a consistent SQLite snapshot of `db_path` and writes an AES-256-GCM encrypted backup to `out_path`.
pub fn encrypt_db_snapshot(
    db_path: &Path,
    out_path: &Path,
    key_bytes: &[u8; 32],
) -> Result<(), BackupError> {
    if !db_path.exists() {
        return Err(BackupError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("database does not exist: {}", db_path.display()),
        )));
    }

    let snap = out_path.with_extension("snapshot.tmp");
    if snap.exists() {
        fs::remove_file(&snap)?;
    }
    let snap_str = snap
        .to_str()
        .ok_or_else(|| BackupError::Unsupported("snapshot path is not valid UTF-8".to_owned()))?;

    {
        let conn = Connection::open(db_path)?;
        if let Err(err) = conn.execute("VACUUM INTO ?1", [snap_str]) {
            let _ = fs::remove_file(&snap);
            return Err(err.into());
        }
    }

    let mut buf = fs::read(&snap)?;
    let _ = fs::write(&snap, vec![0_u8; buf.len()]);
    let _ = fs::remove_file(&snap);

    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| BackupError::InvalidKey("failed to initialize AES-256-GCM key".to_owned()))?;
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::empty(),
        &mut buf,
    )
    .map_err(|_| BackupError::InvalidFormat("AES-256-GCM encryption failed".to_owned()))?;

    let mut out_bytes = Vec::with_capacity(MAGIC.len() + NONCE_LEN + buf.len());
    out_bytes.extend_from_slice(MAGIC);
    out_bytes.extend_from_slice(&nonce_bytes);
    out_bytes.extend_from_slice(&buf);

    let partial = partial_path(out_path);
    write_file_0600(&partial, &out_bytes)?;
    fs::rename(&partial, out_path)?;
    Ok(())
}

/// Decrypts an encrypted backup at `in_path`, verifies SQLite integrity, and writes the restored database to `out_db_path`.
pub fn decrypt_db_snapshot(
    in_path: &Path,
    out_db_path: &Path,
    key_bytes: &[u8; 32],
) -> Result<(), BackupError> {
    if out_db_path.exists() {
        return Err(BackupError::InvalidFormat(format!(
            "destination already exists: {}",
            out_db_path.display()
        )));
    }

    let data = fs::read(in_path)?;
    if data.len() < MAGIC.len() + NONCE_LEN + TAG_LEN || &data[..MAGIC.len()] != MAGIC {
        return Err(BackupError::InvalidFormat(
            "invalid encrypted backup header or truncated payload".to_owned(),
        ));
    }

    let nonce_start = MAGIC.len();
    let ciphertext_start = nonce_start + NONCE_LEN;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&data[nonce_start..ciphertext_start]);
    let mut payload = data[ciphertext_start..].to_vec();

    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| BackupError::InvalidKey("failed to initialize AES-256-GCM key".to_owned()))?;
    let key = LessSafeKey::new(unbound);

    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::empty(),
            &mut payload,
        )
        .map_err(|_| BackupError::Authentication)?;

    let partial = partial_path(out_db_path);
    let write_res = write_file_0600(&partial, plaintext);
    payload.zeroize();
    write_res?;

    if let Err(err) = verify_sqlite_integrity(&partial) {
        let _ = fs::remove_file(&partial);
        return Err(err);
    }

    fs::rename(&partial, out_db_path)?;
    Ok(())
}

fn partial_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".partial");
    PathBuf::from(os)
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn verify_sqlite_integrity(path: &Path) -> Result<(), BackupError> {
    let conn = Connection::open(path).map_err(|err| {
        BackupError::InvalidFormat(format!(
            "restored file is not a valid SQLite database: {err}"
        ))
    })?;
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|err| {
            BackupError::InvalidFormat(format!("restored database integrity check failed: {err}"))
        })?;
    if check != "ok" {
        return Err(BackupError::InvalidFormat(format!(
            "restored database integrity check returned: {check}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::sqlite::SqliteStore;

    #[test]
    fn decode_backup_key_accepts_32_bytes_and_rejects_others() {
        let key = decode_backup_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .expect("32-byte key should decode");
        assert_eq!(key, [0u8; 32]);

        assert!(decode_backup_key("AAAA").is_err());
        assert!(decode_backup_key("").is_err());
    }

    #[test]
    fn encrypted_backup_roundtrip_restores_database() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("relay.db");
        let backup_path = tmp.path().join("relay.db.enc");
        let restored_db = tmp.path().join("restored.db");
        let key = [7u8; 32];

        let store = SqliteStore::open(&db).expect("open store");
        store
            .append_audit_event("admin", "admin.login", "admin")
            .expect("append 1");
        store
            .append_audit_event("admin", "admin.login", "admin")
            .expect("append 2");
        drop(store);

        encrypt_db_snapshot(&db, &backup_path, &key).expect("encrypt backup");

        let backup_bytes = fs::read(&backup_path).expect("read backup");
        assert!(backup_bytes.starts_with(MAGIC));
        assert!(
            !backup_bytes
                .windows(b"SQLite format 3".len())
                .any(|w| w == b"SQLite format 3"),
            "backup must not contain plaintext SQLite header"
        );

        decrypt_db_snapshot(&backup_path, &restored_db, &key).expect("decrypt backup");

        let restored_store = SqliteStore::open(&restored_db).expect("open restored store");
        assert_eq!(
            restored_store.verify_audit_chain().expect("verify chain"),
            (2, true)
        );
        assert_eq!(
            restored_store
                .recent_audit_events(10)
                .expect("recent events")
                .len(),
            2
        );
    }

    #[test]
    fn wrong_key_and_tampered_backup_fail() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("relay.db");
        let backup_path = tmp.path().join("relay.db.enc");
        let key = [1u8; 32];
        let wrong_key = [2u8; 32];

        let store = SqliteStore::open(&db).expect("open store");
        store
            .append_audit_event("admin", "admin.login", "admin")
            .expect("append");
        drop(store);

        encrypt_db_snapshot(&db, &backup_path, &key).expect("encrypt backup");

        let wrong_out = tmp.path().join("wrong.db");
        assert!(decrypt_db_snapshot(&backup_path, &wrong_out, &wrong_key).is_err());

        let mut bytes = fs::read(&backup_path).expect("read backup");
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&backup_path, &bytes).expect("write tampered backup");

        let tampered_out = tmp.path().join("tampered.db");
        assert!(decrypt_db_snapshot(&backup_path, &tampered_out, &key).is_err());
    }

    #[test]
    fn restore_refuses_to_overwrite_existing_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("relay.db");
        let backup_path = tmp.path().join("relay.db.enc");
        let existing_out = tmp.path().join("existing.db");
        let key = [3u8; 32];

        let store = SqliteStore::open(&db).expect("open store");
        drop(store);
        encrypt_db_snapshot(&db, &backup_path, &key).expect("encrypt backup");

        fs::write(&existing_out, b"existing").expect("create target");
        assert!(decrypt_db_snapshot(&backup_path, &existing_out, &key).is_err());
    }

    #[test]
    fn encrypt_overwrites_and_removes_snapshot_temp_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("relay.db");
        let backup_path = tmp.path().join("relay.db.enc");
        let key = [5u8; 32];

        let store = SqliteStore::open(&db).expect("open store");
        store
            .append_audit_event("admin", "admin.login", "admin")
            .expect("append");
        drop(store);

        encrypt_db_snapshot(&db, &backup_path, &key).expect("encrypt backup");

        assert!(
            !backup_path.with_extension("snapshot.tmp").exists(),
            "snapshot temp file must be removed after encryption"
        );
        let backup_bytes = fs::read(&backup_path).expect("read backup");
        assert!(
            !backup_bytes
                .windows(b"SQLite format 3".len())
                .any(|w| w == b"SQLite format 3"),
            "backup must not contain plaintext SQLite header"
        );
    }
}
