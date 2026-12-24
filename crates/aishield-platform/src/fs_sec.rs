use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

/// Verifies `candidate` resolves inside `root` after canonicalization (blocks traversal/symlink escape).
pub fn ensure_within_root(root: &Path, candidate: &Path) -> Result<PathBuf> {
    let canon_root = root
        .canonicalize()
        .with_context(|| format!("failed to canonicalize root {}", root.display()))?;
    let canon_candidate = candidate
        .canonicalize()
        .with_context(|| format!("failed to canonicalize target {}", candidate.display()))?;
    if !canon_candidate.starts_with(&canon_root) {
        bail!(
            "path {} escapes root {}",
            canon_candidate.display(),
            canon_root.display()
        );
    }
    Ok(canon_candidate)
}

/// Hardens a quarantined file against accidental execution.
/// On Unix strips execute bits (`0600`). On Windows appends `.quarantined`.
pub fn harden_quarantined_file(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms)?;
        Ok(path.to_path_buf())
    }
    #[cfg(windows)]
    {
        let mut name = path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        if !name.to_string_lossy().ends_with(".quarantined") {
            name.push(".quarantined");
        }
        let target = path.with_file_name(name);
        std::fs::rename(path, &target)?;
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn ensure_within_root_blocks_parent_escape() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vault");
        let outside = dir.path().join("outside.txt");
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, "secret").unwrap();

        let escaped = root.join("..").join("outside.txt");
        assert!(ensure_within_root(&root, &escaped).is_err());
    }

    #[test]
    fn ensure_within_root_accepts_child() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vault");
        fs::create_dir_all(&root).unwrap();
        let child = root.join("item.txt");
        fs::write(&child, "ok").unwrap();

        assert!(ensure_within_root(&root, &child).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn harden_strips_execute_bits_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("evil.sh");
        fs::write(&f, "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();

        let out = harden_quarantined_file(&f).unwrap();
        let mode = fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
