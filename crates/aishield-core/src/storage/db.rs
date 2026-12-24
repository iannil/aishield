use anyhow::{Context, Result};
use rusqlite::Connection;
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;

#[cfg(unix)]
fn set_mode_0600_if_exists(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("set 0600 permissions on {}", path.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(unix)]
fn restrict_db_permissions(db_path: &Path) -> Result<()> {
    set_mode_0600_if_exists(db_path)?;
    set_mode_0600_if_exists(&sidecar_path(db_path, "-wal"))?;
    set_mode_0600_if_exists(&sidecar_path(db_path, "-shm"))?;
    Ok(())
}

pub struct Storage {
    pub(crate) conn: Connection,
}

impl Storage {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create db dir {}", parent.display()))?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if !db_path.exists() {
                fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o600)
                    .open(db_path)
                    .with_context(|| format!("create db file {}", db_path.display()))?;
            }
            restrict_db_permissions(db_path)?;
        }
        let conn = Connection::open(db_path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA journal_mode = WAL;")?;
        let s = Self { conn };
        s.migrate()?;
        #[cfg(unix)]
        restrict_db_permissions(db_path)?;
        Ok(s)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let s = Self { conn };
        s.migrate()?;
        Ok(s)
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS trust_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                canonical_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                decision TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(canonical_path, sha256)
            );
            CREATE TABLE IF NOT EXISTS quarantine_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL,
                vault_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                reason_json TEXT NOT NULL,
                quarantined_at TEXT NOT NULL,
                restored_at TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                target_path TEXT NOT NULL,
                sha256 TEXT,
                layer0_severity TEXT NOT NULL,
                final_severity TEXT NOT NULL,
                model_status TEXT NOT NULL,
                decision TEXT NOT NULL,
                findings_json TEXT NOT NULL
            );",
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_configures_wal_and_busy_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("aishield.db");
        let store = Storage::open(&db_path).unwrap();

        let mode: String = store
            .conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        let timeout_ms: i64 = store
            .conn
            .query_row("PRAGMA busy_timeout;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(timeout_ms, 5000);
    }

    #[cfg(unix)]
    #[test]
    fn open_restricts_db_permissions_to_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("aishield.db");
        let _store = Storage::open(&db_path).unwrap();

        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        for suffix in ["-wal", "-shm"] {
            let sidecar = sidecar_path(&db_path, suffix);
            if sidecar.exists() {
                let sidecar_mode = fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777;
                assert_eq!(sidecar_mode, 0o600);
            }
        }
    }
}
