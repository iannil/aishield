use crate::hash::hash_file_sha256;
use crate::model::DEFAULT_MAX_FILE_BYTES;
use crate::storage::db::Storage;
use aishield_platform::{ensure_within_root, harden_quarantined_file};
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAX_VAULT_FILENAME_BYTES: usize = 240;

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

fn generate_vault_nonce_hex() -> Result<String> {
    let mut buf = [0u8; 4];
    getrandom::getrandom(&mut buf).map_err(|e| anyhow!("OS CSPRNG unavailable: {e}"))?;
    Ok(hex::encode(buf))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn build_vault_filename(ts: &str, sha256: &str, nonce_hex: &str, raw_name: &str) -> String {
    let prefix = format!("{ts}_{}_{}_", &sha256[..12], nonce_hex);
    let sanitized: String = raw_name
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let max_name_bytes = MAX_VAULT_FILENAME_BYTES.saturating_sub(prefix.len());
    let trimmed = truncate_utf8_bytes(&sanitized, max_name_bytes);
    let safe_name = if trimmed.is_empty() {
        truncate_utf8_bytes("file", max_name_bytes)
    } else {
        trimmed
    };
    format!("{prefix}{safe_name}")
}

fn copy_file_new(src: &Path, dst: &Path) -> Result<()> {
    let mut src_file = File::open(src)?;
    // Open dst with create_new(true) outside cleanup so AlreadyExists never deletes an existing target.
    let mut dst_file = OpenOptions::new().write(true).create_new(true).open(dst)?;
    let write_res = (|| -> io::Result<()> {
        io::copy(&mut src_file, &mut dst_file)?;
        dst_file.sync_all()
    })();
    if let Err(err) = write_res {
        drop(dst_file);
        let _ = fs::remove_file(dst);
        return Err(err.into());
    }
    Ok(())
}

fn promote_temp_file_new(tmp_path: &Path, dest: &Path) -> Result<()> {
    match fs::hard_link(tmp_path, dest) {
        Ok(()) => {
            if let Err(err) = fs::remove_file(tmp_path) {
                let _ = fs::remove_file(dest);
                let _ = fs::remove_file(tmp_path);
                return Err(err).context("remove temporary quarantine part file");
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(tmp_path);
            bail!("quarantine destination already exists: {}", dest.display());
        }
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
            if dest.exists() || fs::symlink_metadata(dest).is_ok() {
                let _ = fs::remove_file(tmp_path);
                bail!("quarantine destination already exists: {}", dest.display());
            }
            if let Err(rename_err) = fs::rename(tmp_path, dest) {
                let _ = fs::remove_file(tmp_path);
                return Err(rename_err).context("rename temporary quarantine part file");
            }
            Ok(())
        }
        Err(err) => {
            let _ = fs::remove_file(tmp_path);
            Err(err).context("link temporary quarantine part file to vault destination")
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_and_hash_new(
    src: &Path,
    expected_unix_id: Option<(u64, u64)>,
    quarantine_dir: &Path,
    ts: &str,
    nonce_hex: &str,
    file_name: &str,
    max_bytes: u64,
    expected_sha256: Option<&str>,
) -> Result<(PathBuf, String)> {
    let mut src_file = File::open(src).with_context(|| format!("open {}", src.display()))?;
    let src_meta = src_file
        .metadata()
        .with_context(|| format!("stat open {}", src.display()))?;
    if !src_meta.is_file() {
        bail!("quarantine target is not a regular file: {}", src.display());
    }
    #[cfg(unix)]
    if let Some((expected_dev, expected_ino)) = expected_unix_id {
        use std::os::unix::fs::MetadataExt;
        if (src_meta.dev(), src_meta.ino()) != (expected_dev, expected_ino) {
            bail!("quarantine target changed before open: {}", src.display());
        }
    }
    #[cfg(not(unix))]
    let _ = expected_unix_id;

    let tmp_path = quarantine_dir.join(format!(".{ts}_{nonce_hex}.part"));
    // Open tmp_path with create_new(true) outside cleanup so AlreadyExists never deletes an existing file.
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("create temporary quarantine file {}", tmp_path.display()))?;

    let stream_res = (|| -> Result<String> {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 8192];
        let mut total: u64 = 0;
        loop {
            let n = match src_file.read(&mut buf) {
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            };
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                bail!(
                    "file exceeds max quarantine size ({max_bytes} bytes): {}",
                    src.display()
                );
            }
            hasher.update(&buf[..n]);
            tmp_file.write_all(&buf[..n])?;
        }
        tmp_file.sync_all()?;
        Ok(hex::encode(hasher.finalize()))
    })();

    drop(tmp_file);
    let sha256 = match stream_res {
        Ok(digest) => digest,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if let Some(expected) = expected_sha256 {
        if sha256 != expected {
            let _ = fs::remove_file(&tmp_path);
            bail!(
                "cannot quarantine {}: file changed since alert (expected {expected}, got {sha256})",
                src.display()
            );
        }
    }

    let vault_filename = build_vault_filename(ts, &sha256, nonce_hex, file_name);
    let dest = quarantine_dir.join(vault_filename);
    promote_temp_file_new(&tmp_path, &dest)?;
    Ok((dest, sha256))
}

impl Storage {
    pub fn quarantine_file(
        &self,
        target: &Path,
        quarantine_dir: &Path,
        reason_json: &str,
    ) -> Result<QuarantineItem> {
        self.quarantine_file_with_expected_sha(target, quarantine_dir, reason_json, None)
    }

    pub fn quarantine_file_with_expected_sha(
        &self,
        target: &Path,
        quarantine_dir: &Path,
        reason_json: &str,
        expected_sha256: Option<&str>,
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

        let canon = target.canonicalize()?;
        let canon_meta = fs::symlink_metadata(&canon)
            .with_context(|| format!("stat canonical {}", canon.display()))?;
        if canon_meta.file_type().is_symlink() || !canon_meta.is_file() {
            bail!(
                "canonical quarantine target is not a regular file: {}",
                canon.display()
            );
        }
        let expected_unix_id: Option<(u64, u64)>;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta_id = (meta.dev(), meta.ino());
            let canon_id = (canon_meta.dev(), canon_meta.ino());
            if meta_id != canon_id {
                bail!(
                    "quarantine target changed during canonicalization: {}",
                    target.display()
                );
            }
            expected_unix_id = Some(canon_id);
        }
        #[cfg(not(unix))]
        {
            expected_unix_id = None;
        }

        fs::create_dir_all(quarantine_dir)?;
        let ts = Utc::now().format("%Y%m%d%H%M%S").to_string();
        let nonce_hex = generate_vault_nonce_hex()?;
        let raw_name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let max_bytes = DEFAULT_MAX_FILE_BYTES.saturating_mul(50);

        let (dest, sha256) = copy_and_hash_new(
            &canon,
            expected_unix_id,
            quarantine_dir,
            &ts,
            &nonce_hex,
            raw_name,
            max_bytes,
            expected_sha256,
        )?;

        if let Err(err) = ensure_within_root(quarantine_dir, &dest) {
            let _ = fs::remove_file(&dest);
            return Err(err);
        }
        let hardened = match harden_quarantined_file(&dest) {
            Ok(p) => p,
            Err(err) => {
                let _ = fs::remove_file(&dest);
                return Err(err.into());
            }
        };
        let verified_vault = match ensure_within_root(quarantine_dir, &hardened) {
            Ok(p) => p,
            Err(err) => {
                let _ = fs::remove_file(&hardened);
                let _ = fs::remove_file(&dest);
                return Err(err);
            }
        };

        let now = Utc::now().to_rfc3339();
        let insert_res = self.conn.execute(
            "INSERT INTO quarantine_items (original_path, vault_path, sha256, reason_json, quarantined_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                canon.to_string_lossy(),
                verified_vault.to_string_lossy(),
                sha256,
                reason_json,
                now
            ],
        );
        if let Err(err) = insert_res {
            let _ = fs::remove_file(&verified_vault);
            let _ = fs::remove_file(&dest);
            return Err(err.into());
        }
        let id = self.conn.last_insert_rowid();

        if let Err(err) = fs::remove_file(&canon) {
            let _ = self
                .conn
                .execute("DELETE FROM quarantine_items WHERE id = ?1", params![id]);
            let _ = fs::remove_file(&verified_vault);
            return Err(err)
                .with_context(|| format!("remove original file {}", canon.display()));
        }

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

        copy_file_new(&vault_path, &orig_path)?;

        let now = Utc::now().to_rfc3339();
        let changed = self.conn.execute(
            "UPDATE quarantine_items SET restored_at = ?1 WHERE id = ?2 AND restored_at IS NULL",
            params![now, id],
        )?;
        if changed == 0 {
            let _ = fs::remove_file(&orig_path);
            bail!("quarantine item {id} was already restored concurrently");
        }

        fs::remove_file(&vault_path)
            .with_context(|| format!("remove vault file {}", vault_path.display()))?;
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

        // Create conflicting destination file -> restore refuses overwrite and preserves it
        fs::write(&f, "replacement").unwrap();
        let err = store.quarantine_restore(item.id).unwrap_err();
        assert!(err.to_string().contains("already exists"));
        assert_eq!(fs::read_to_string(&f).unwrap(), "replacement");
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

    #[test]
    fn quarantine_unique_filename_and_length_cap() {
        let long_name = format!("{}.sh", "a".repeat(300));
        let name1 = build_vault_filename("20261224101010", &"0".repeat(64), "deadbeef", &long_name);
        let name2 = build_vault_filename("20261224101010", &"0".repeat(64), "cafebabe", &long_name);
        assert!(name1.len() <= MAX_VAULT_FILENAME_BYTES);
        assert!(name2.len() <= MAX_VAULT_FILENAME_BYTES);
        assert_ne!(name1, name2);
    }

    #[test]
    fn quarantine_db_failure_rolls_back_vault_and_preserves_original() {
        let dir = tempfile::tempdir().unwrap();
        let vault_dir = dir.path().join("vault");
        let f = dir.path().join("keep_me.sh");
        fs::write(&f, "important").unwrap();

        let store = Storage::open_in_memory().unwrap();
        // Force INSERT failure by dropping the quarantine_items table.
        store
            .conn
            .execute_batch("DROP TABLE quarantine_items;")
            .unwrap();

        let err = store
            .quarantine_file(&f, &vault_dir, r#"{"rule":"test"}"#)
            .unwrap_err();
        assert!(!err.to_string().is_empty());
        // Original file is preserved and vault directory has no orphaned files.
        assert_eq!(fs::read_to_string(&f).unwrap(), "important");
        let remaining: Vec<_> = fs::read_dir(&vault_dir).unwrap().collect();
        assert!(remaining.is_empty());
    }

    #[test]
    fn copy_file_new_preserves_existing_target_on_already_exists() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.txt");
        let dst = dir.path().join("dst.txt");
        fs::write(&src, "new content").unwrap();
        fs::write(&dst, "preexisting").unwrap();

        let err = copy_file_new(&src, &dst).unwrap_err();
        let io_err = err.downcast_ref::<io::Error>().unwrap();
        assert_eq!(io_err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&dst).unwrap(), "preexisting");
    }

    #[test]
    fn quarantine_with_expected_sha_refuses_mismatch_and_leaves_file_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let vault_dir = dir.path().join("vault");
        let f = dir.path().join("changing.sh");
        fs::write(&f, "modified content").unwrap();

        let store = Storage::open_in_memory().unwrap();
        let wrong_sha = "0".repeat(64);
        let err = store
            .quarantine_file_with_expected_sha(&f, &vault_dir, r#"{"rule":"test"}"#, Some(&wrong_sha))
            .unwrap_err();
        assert!(err.to_string().contains("file changed"), "{err}");
        assert_eq!(fs::read_to_string(&f).unwrap(), "modified content");
        let remaining: Vec<_> = fs::read_dir(&vault_dir).unwrap().collect();
        assert!(
            remaining.is_empty(),
            "expected no vault/temp files after hash mismatch, got {remaining:?}"
        );
        assert!(store.quarantine_list().unwrap().is_empty());

        let actual_sha = hash_file_sha256(&f, DEFAULT_MAX_FILE_BYTES).unwrap();
        let item = store
            .quarantine_file_with_expected_sha(
                &f,
                &vault_dir,
                r#"{"rule":"test"}"#,
                Some(&actual_sha),
            )
            .unwrap();
        assert_eq!(item.sha256, actual_sha);
        assert!(!f.exists());
    }

    #[test]
    fn copy_and_hash_new_cleans_up_temp_file_on_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let vault_dir = dir.path().join("vault");
        fs::create_dir_all(&vault_dir).unwrap();
        let f = dir.path().join("too_big.sh");
        fs::write(&f, "0123456789").unwrap();

        let err = copy_and_hash_new(
            &f,
            None,
            &vault_dir,
            "20261224120000",
            "deadbeef",
            "too_big.sh",
            5,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds max quarantine size"), "{err}");
        assert_eq!(fs::read_to_string(&f).unwrap(), "0123456789");
        let remaining: Vec<_> = fs::read_dir(&vault_dir).unwrap().collect();
        assert!(remaining.is_empty(), "temp .part file leaked: {remaining:?}");
    }
}
