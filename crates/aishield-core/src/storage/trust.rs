use crate::storage::db::Storage;
use anyhow::{bail, Result};
use chrono::Utc;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustEntry {
    pub id: i64,
    pub canonical_path: String,
    pub sha256: String,
    pub decision: String,
    pub note: String,
    pub created_at: String,
}

impl Storage {
    pub fn trust_set(&self, path: &Path, sha256: &str, decision: &str, note: &str) -> Result<()> {
        if !matches!(decision, "allow" | "block" | "quarantine") {
            bail!("invalid trust decision '{decision}': expected allow, block, or quarantine");
        }
        let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO trust_entries (canonical_path, sha256, decision, note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(canonical_path, sha256)
             DO UPDATE SET decision = excluded.decision, note = excluded.note, created_at = excluded.created_at",
            params![canon.to_string_lossy(), sha256, decision, note, now],
        )?;
        Ok(())
    }

    pub fn trust_lookup(&self, path: &Path, sha256: &str) -> Result<Option<String>> {
        let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let out = self
            .conn
            .query_row(
                "SELECT decision FROM trust_entries WHERE canonical_path = ?1 AND sha256 = ?2",
                params![canon.to_string_lossy(), sha256],
                |row| row.get(0),
            )
            .optional()?;
        Ok(out)
    }

    pub fn trust_list(&self) -> Result<Vec<TrustEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, canonical_path, sha256, decision, note, created_at
             FROM trust_entries ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TrustEntry {
                id: row.get(0)?,
                canonical_path: row.get(1)?,
                sha256: row.get(2)?,
                decision: row.get(3)?,
                note: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn trust_revoke(&self, id: i64) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM trust_entries WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn trust_crud_and_hash_binding() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("SKILL.md");
        fs::write(&f, "hello").unwrap();

        let store = Storage::open_in_memory().unwrap();
        store.trust_set(&f, "abc123", "allow", "reviewed").unwrap();

        assert_eq!(
            store.trust_lookup(&f, "abc123").unwrap(),
            Some("allow".to_string())
        );
        assert_eq!(store.trust_lookup(&f, "different_hash").unwrap(), None);

        // Upsert updates decision and note for same (canonical_path, sha256)
        store.trust_set(&f, "abc123", "block", "updated").unwrap();
        assert_eq!(
            store.trust_lookup(&f, "abc123").unwrap(),
            Some("block".to_string())
        );

        let entries = store.trust_list().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].note, "updated");

        assert!(store.trust_revoke(entries[0].id).unwrap());
        assert!(!store.trust_revoke(entries[0].id).unwrap());
        assert_eq!(store.trust_lookup(&f, "abc123").unwrap(), None);
    }

    #[test]
    fn trust_set_rejects_invalid_decision() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("SKILL.md");
        fs::write(&f, "hello").unwrap();

        let store = Storage::open_in_memory().unwrap();
        let err = store
            .trust_set(&f, "abc123", "permit_all", "bad")
            .unwrap_err();
        assert!(err.to_string().contains("invalid trust decision"));
    }
}
