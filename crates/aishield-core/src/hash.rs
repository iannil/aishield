use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use walkdir::WalkDir;

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn hash_file_sha256(path: &Path, max_bytes: u64) -> Result<String> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn read_text_bounded(path: &Path, max_bytes: u64) -> Result<Option<String>> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.is_file() || meta.len() > max_bytes {
        return Ok(None);
    }
    let file = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes).read_to_end(&mut buf)?;
    if buf.contains(&0) {
        return Ok(None); // likely binary
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

pub fn hash_directory_sha256(
    dir: &Path,
    max_depth: usize,
    max_file_bytes: u64,
) -> Result<(String, usize)> {
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    let walker = WalkDir::new(dir)
        .max_depth(max_depth)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git"
        });

    for entry in walker.filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(dir)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if let Ok(h) = hash_file_sha256(entry.path(), max_file_bytes) {
            entries.insert(rel, h);
        }
    }

    let mut hasher = Sha256::new();
    for (rel, h) in &entries {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(h.as_bytes());
        hasher.update(b"\n");
    }
    Ok((hex::encode(hasher.finalize()), entries.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_hash_changes_on_single_byte_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("SKILL.md");
        fs::write(&f, "safe instructions").unwrap();
        let (h1, c1) = hash_directory_sha256(dir.path(), 4, 1024 * 1024).unwrap();
        assert_eq!(c1, 1);

        fs::write(&f, "safe instruction!").unwrap();
        let (h2, _) = hash_directory_sha256(dir.path(), 4, 1024 * 1024).unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn read_text_skips_binary_and_oversize() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("a.bin");
        fs::write(&bin, [0u8, 1, 2, 3]).unwrap();
        assert!(read_text_bounded(&bin, 1024).unwrap().is_none());

        let big = dir.path().join("big.txt");
        fs::write(&big, "abcdefgh").unwrap();
        assert!(read_text_bounded(&big, 4).unwrap().is_none());
    }
}
