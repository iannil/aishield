use crate::hash::hash_file_sha256;
use crate::model::DEFAULT_MAX_FILE_BYTES;
use crate::storage::db::Storage;
use aishield_platform::{ensure_within_root, harden_quarantined_file};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: i64,
    pub original_path: String,
    pub vault_path: String,
    pub sha256: String,
    pub reason_json: String,
    pub quarantined_at: String,
    pub restored_at: Option<String>,
}

impl Storage {
    pub fn quarantine_file(
        &self,
        target: &Path,
        quarantine_dir: &Path,
        reason_json: &str,
    ) -> Result<QuarantineItem> {
        let meta =
            fs::symlink_metadata(target).with_context(|| format!("stat {}", target.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to quarantine symlink directly: {}",
                target.display()
            );
        }
        if !meta.is_file() {
            bail!(
                "quarantine target is not a regular file: {}",
                target.display()
            );
        }
        fs::create_dir_all(quarantine_dir)?;
        let canon = target.canonicalize()?;
        let sha256 = hash_file_sha256(&canon, DEFAULT_MAX_FILE_BYTES.saturating_mul(50))?;
        let ts = Utc::now().format("%Y%m%d%H%M%S").to_string();
        let file_name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let dest = quarantine_dir.join(format!("{ts}_{}_{}", &sha256[..12], file_name));

        if fs::rename(&canon, &dest).is_err() {
            fs::copy(&canon, &dest)?;
            fs::remove_file(&canon)?;
        }
        let hardened = harden_quarantined_file(&dest)?;
        let verified_vault = ensure_within_root(quarantine_dir, &hardened)?;
        let now = Utc::now().to_rfc3339();

        self.conn.execute(
            "INSERT INTO quarantine_items (original_path, vault_path, sha256, reason_json, quarantined_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                canon.to_string_lossy(),
                verified_vault.to_string_lossy(),
                sha256,
                reason_json,
                now
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        Ok(QuarantineItem {
            id,
            original_path: canon.to_string_lossy().into_owned(),
            vault_path: verified_vault.to_string_lossy().into_owned(),
            sha256,
            reason_json: reason_json.to_string(),
            quarantined_at: now,
            restored_at: None,
        })
    }

    pub fn quarantine_restore(&self, id: i64) -> Result<PathBuf> {
        let (orig, vault, sha256, restored): (String, String, String, Option<String>) =
            self.conn.query_row(
                "SELECT original_path, vault_path, sha256, restored_at FROM quarantine_items WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
        if restored.is_some() {
            bail!("quarantine item {id} was already restored");
        }
        let orig_path = PathBuf::from(&orig);
        let vault_path = PathBuf::from(&vault);
        if orig_path.exists() || fs::symlink_metadata(&orig_path).is_ok() {
            bail!(
                "destination {} already exists; refusing to overwrite",
                orig_path.display()
            );
        }
        let vault_meta = fs::symlink_metadata(&vault_path)
            .with_context(|| format!("stat vault item {}", vault_path.display()))?;
        if vault_meta.file_type().is_symlink() || !vault_meta.is_file() {
            bail!(
                "vault item {} is not a regular file; refusing restore",
                vault_path.display()
            );
        }
        let actual = hash_file_sha256(&vault_path, DEFAULT_MAX_FILE_BYTES.saturating_mul(50))?;
        if actual != sha256 {
            bail!("vault file hash mismatch for item {id}; refusing restore");
        }
        if let Some(parent) = orig_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::rename(&vault_path, &orig_path).is_err() {
            fs::copy(&vault_path, &orig_path)?;
            fs::remove_file(&vault_path)?;
        }
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE quarantine_items SET restored_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        Ok(orig_path)
    }

    pub fn quarantine_list(&self) -> Result<Vec<QuarantineItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, original_path, vault_path, sha256, reason_json, quarantined_at, restored_at
             FROM quarantine_items ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(QuarantineItem {
                id: row.get(0)?,
                original_path: row.get(1)?,
                vault_path: row.get(2)?,
                sha256: row.get(3)?,
                reason_json: row.get(4)?,
                quarantined_at: row.get(5)?,
                restored_at: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn quarantine_refuses_symlink() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let vault_dir = dir.path().join("vault");
        let real = dir.path().join("real.sh");
        let link = dir.path().join("link.sh");
        fs::write(&real, "echo hi").unwrap();
        symlink(&real, &link).unwrap();

        let store = Storage::open_in_memory().unwrap();
        let err = store
            .quarantine_file(&link, &vault_dir, r#"{"rule":"test"}"#)
            .unwrap_err();
        assert!(err.to_string().contains("symlink"));
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_strips_execute_bits_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let vault_dir = dir.path().join("vault");
        let f = dir.path().join("payload.sh");
        fs::write(&f, "#!/bin/sh\necho x").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();

        let store = Storage::open_in_memory().unwrap();
        let item = store
            .quarantine_file(&f, &vault_dir, r#"{"rule":"test"}"#)
            .unwrap();
        let mode = fs::metadata(&item.vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn quarantine_restore_refuses_overwrite_and_hash_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let vault_dir = dir.path().join("vault");
        let f = dir.path().join("evil.sh");
        fs::write(&f, "original").unwrap();

        let store = Storage::open_in_memory().unwrap();
        let item = store
            .quarantine_file(&f, &vault_dir, r#"{"rule":"test"}"#)
            .unwrap();

        // Create conflicting destination file -> restore refuses overwrite
        fs::write(&f, "replacement").unwrap();
        let err = store.quarantine_restore(item.id).unwrap_err();
        assert!(err.to_string().contains("already exists"));
        fs::remove_file(&f).unwrap();

        // Tamper vault file -> restore refuses hash mismatch
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&item.vault_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&item.vault_path, "tampered").unwrap();
        let err = store.quarantine_restore(item.id).unwrap_err();
        assert!(err.to_string().contains("hash mismatch"));
    }
}
