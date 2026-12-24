use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

/// Maximum permitted size for any verified model or server artifact (8 GiB).
pub const MAX_ARTIFACT_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const STREAM_BUF_BYTES: usize = 64 * 1024;
const MAX_PART_BASENAME_BYTES: usize = 180;

fn default_manifest_version() -> u32 {
    1
}

/// Classification of downloadable/installable local LLM artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    ServerBinary,
    ModelWeights,
}

/// Single pinned artifact entry inside an [`ArtifactManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactEntry {
    pub id: String,
    pub label: String,
    pub os: String,
    pub arch: String,
    pub url: String,
    pub sha256: String,
    pub max_bytes: u64,
    pub kind: ArtifactKind,
}

impl ArtifactEntry {
    /// Validates all fields of this artifact entry against security and schema invariants.
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            bail!("artifact id must not be empty");
        }
        if self
            .id
            .chars()
            .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_whitespace() || c.is_control())
        {
            bail!("artifact id '{}' contains invalid characters", self.id);
        }
        if self.label.trim().is_empty() {
            bail!("artifact '{}' label must not be empty", self.id);
        }
        if self.os.trim().is_empty() {
            bail!("artifact '{}' os must not be empty", self.id);
        }
        if self.arch.trim().is_empty() {
            bail!("artifact '{}' arch must not be empty", self.id);
        }
        validate_https_url(&self.url)
            .with_context(|| format!("invalid url for artifact '{}'", self.id))?;
        validate_sha256_hex(&self.sha256)
            .with_context(|| format!("invalid sha256 for artifact '{}'", self.id))?;
        validate_max_bytes(self.max_bytes)
            .with_context(|| format!("invalid max_bytes for artifact '{}'", self.id))?;
        Ok(())
    }
}

/// Verified manifest listing pinned-hash local LLM server binaries and GGUF weights.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactManifest {
    #[serde(default = "default_manifest_version")]
    pub version: u32,
    pub artifacts: Vec<ArtifactEntry>,
}

impl ArtifactManifest {
    /// Validates manifest-level metadata, uniqueness of entry IDs, and every entry.
    pub fn validate(&self) -> Result<()> {
        if self.version == 0 {
            bail!("manifest version must be >= 1");
        }
        let mut seen_ids = HashSet::with_capacity(self.artifacts.len());
        for entry in &self.artifacts {
            entry.validate()?;
            if !seen_ids.insert(entry.id.as_str()) {
                bail!("duplicate artifact id '{}' in manifest", entry.id);
            }
        }
        Ok(())
    }
}

/// Validates that a string is a 64-character hexadecimal SHA-256 digest.
pub fn validate_sha256_hex(digest: &str) -> Result<()> {
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("expected 64-character hexadecimal SHA-256 digest");
    }
    Ok(())
}

fn validate_max_bytes(max_bytes: u64) -> Result<()> {
    if max_bytes == 0 {
        bail!("max_bytes must be greater than 0");
    }
    if max_bytes > MAX_ARTIFACT_BYTES {
        bail!("max_bytes ({max_bytes}) exceeds MAX_ARTIFACT_BYTES ({MAX_ARTIFACT_BYTES})");
    }
    Ok(())
}

fn validate_https_url(url: &str) -> Result<()> {
    if url != url.trim() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("artifact URL must not contain whitespace or control characters");
    }
    let Some(rest) = url.strip_prefix("https://") else {
        bail!("artifact URL must use https:// scheme");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        bail!("invalid authority in artifact URL '{url}'");
    }
    let (host, port_opt) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((ipv6_host, after)) = inner.split_once(']') else {
            bail!("unclosed IPv6 host bracket in artifact URL '{url}'");
        };
        let port = if after.is_empty() {
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            Some(port_str)
        } else {
            bail!("invalid trailing characters after IPv6 host in '{url}'");
        };
        (ipv6_host, port)
    } else {
        if authority.contains(']') {
            bail!("unexpected ']' in artifact URL host '{url}'");
        }
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        bail!("empty host in artifact URL '{url}'");
    }
    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid port '{port_str}' in artifact URL '{url}'");
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow!("port out of range '{port_str}' in artifact URL '{url}'"))?;
        if port == 0 {
            bail!("port 0 is not allowed in artifact URL '{url}'");
        }
    }
    Ok(())
}

/// Parses and validates an artifact manifest from JSON text.
pub fn parse_and_validate_manifest(json: &str) -> Result<ArtifactManifest> {
    let manifest: ArtifactManifest =
        serde_json::from_str(json).context("failed to parse artifact manifest JSON")?;
    manifest.validate()?;
    Ok(manifest)
}

/// Loads and validates an artifact manifest from a regular non-symlink JSON file.
pub fn load_and_validate_manifest(path: &Path) -> Result<ArtifactManifest> {
    let lmeta = fs::symlink_metadata(path)
        .with_context(|| format!("stat manifest {}", path.display()))?;
    if lmeta.file_type().is_symlink() {
        bail!("refusing symlink manifest file: {}", path.display());
    }
    if !lmeta.is_file() {
        bail!("manifest path is not a regular file: {}", path.display());
    }

    let file = File::open(path).with_context(|| format!("open manifest {}", path.display()))?;
    let fmeta = file
        .metadata()
        .with_context(|| format!("stat open manifest {}", path.display()))?;
    if !fmeta.is_file() {
        bail!("manifest path is not a regular file: {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
            bail!("manifest file changed during open: {}", path.display());
        }
    }

    let mut limited = file.take(MAX_MANIFEST_BYTES + 1);
    let mut raw = Vec::new();
    limited
        .read_to_end(&mut raw)
        .with_context(|| format!("read manifest {}", path.display()))?;
    if raw.len() as u64 > MAX_MANIFEST_BYTES {
        bail!(
            "manifest exceeds maximum size ({MAX_MANIFEST_BYTES} bytes): {}",
            path.display()
        );
    }
    let text = std::str::from_utf8(&raw)
        .with_context(|| format!("manifest is not valid UTF-8: {}", path.display()))?;
    parse_and_validate_manifest(text)
}

/// Verifies that `path` is a regular non-symlink file within `max_bytes` whose SHA-256 matches `expected_sha256`.
pub fn verify_file_sha256(path: &Path, expected_sha256: &str, max_bytes: u64) -> Result<String> {
    validate_sha256_hex(expected_sha256)?;
    validate_max_bytes(max_bytes)?;

    let lmeta =
        fs::symlink_metadata(path).with_context(|| format!("stat artifact {}", path.display()))?;
    if lmeta.file_type().is_symlink() {
        bail!("refusing symlink artifact: {}", path.display());
    }
    if !lmeta.is_file() {
        bail!("artifact is not a regular file: {}", path.display());
    }

    let mut file = File::open(path).with_context(|| format!("open artifact {}", path.display()))?;
    let fmeta = file
        .metadata()
        .with_context(|| format!("stat open artifact {}", path.display()))?;
    if !fmeta.is_file() {
        bail!("artifact is not a regular file: {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (lmeta.dev(), lmeta.ino()) {
            bail!("artifact changed during open: {}", path.display());
        }
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("read artifact {}", path.display()))
            }
        };
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| anyhow!("artifact size overflow: {}", path.display()))?;
        if total > max_bytes {
            bail!(
                "artifact exceeds max_bytes ({max_bytes} bytes): {}",
                path.display()
            );
        }
        hasher.update(&buf[..n]);
    }

    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        bail!(
            "SHA-256 mismatch for {}: expected {}, got {actual}",
            path.display(),
            expected_sha256.to_ascii_lowercase()
        );
    }
    Ok(actual)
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

fn build_part_filename(dest_name: &str) -> Result<String> {
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|e| anyhow!("OS CSPRNG unavailable: {e}"))?;
    let nonce_hex = hex::encode(nonce);
    let sanitized: String = dest_name
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = truncate_utf8_bytes(&sanitized, MAX_PART_BASENAME_BYTES);
    let base = if trimmed.is_empty() {
        "artifact"
    } else {
        trimmed
    };
    Ok(format!(".{base}.{nonce_hex}.part"))
}

fn ensure_valid_parent_and_dest(parent: &Path, dest: &Path) -> Result<()> {
    let parent_meta = fs::symlink_metadata(parent)
        .with_context(|| format!("stat destination parent {}", parent.display()))?;
    if parent_meta.file_type().is_symlink() {
        bail!("refusing symlink parent directory: {}", parent.display());
    }
    if !parent_meta.is_dir() {
        bail!(
            "destination parent is not a directory: {}",
            parent.display()
        );
    }

    match fs::symlink_metadata(dest) {
        Ok(dest_meta) => {
            if dest_meta.file_type().is_symlink() {
                bail!("refusing symlink destination: {}", dest.display());
            }
            if !dest_meta.is_file() {
                bail!(
                    "destination exists and is not a regular file: {}",
                    dest.display()
                );
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("stat destination {}", dest.display()));
        }
    }
    Ok(())
}

/// Streams bytes from `reader` into a unique sibling `.part` file up to `max_bytes`, verifies its
/// SHA-256 against `expected_sha256`, sets permissions, and atomically installs it at `dest`.
///
/// Refuses symlink parents or destinations, and deletes the temporary `.part` file on any size
/// overflow, I/O error, or digest mismatch.
pub fn verify_and_install_stream<R: Read>(
    mut reader: R,
    dest: &Path,
    expected_sha256: &str,
    max_bytes: u64,
    executable: bool,
) -> Result<()> {
    validate_sha256_hex(expected_sha256)?;
    validate_max_bytes(max_bytes)?;

    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| anyhow!("destination must have a valid file name: {}", dest.display()))?;
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_valid_parent_and_dest(parent, dest)?;

    let part_path = parent.join(build_part_filename(file_name)?);
    let mut part_opts = OpenOptions::new();
    part_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        part_opts.mode(0o600);
    }
    let mut part_file = part_opts
        .open(&part_path)
        .with_context(|| format!("create temporary part file {}", part_path.display()))?;

    let stream_res = (|| -> Result<()> {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; STREAM_BUF_BYTES];
        let mut total: u64 = 0;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err).context("read artifact stream"),
            };
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or_else(|| anyhow!("artifact stream byte count overflow"))?;
            if total > max_bytes {
                bail!("artifact stream exceeds max_bytes ({max_bytes} bytes)");
            }
            part_file
                .write_all(&buf[..n])
                .with_context(|| format!("write temporary part file {}", part_path.display()))?;
            hasher.update(&buf[..n]);
        }

        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            bail!(
                "SHA-256 mismatch: expected {}, got {actual}",
                expected_sha256.to_ascii_lowercase()
            );
        }

        part_file
            .sync_all()
            .with_context(|| format!("sync temporary part file {}", part_path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if executable { 0o755 } else { 0o600 };
            part_file
                .set_permissions(fs::Permissions::from_mode(mode))
                .with_context(|| {
                    format!(
                        "set permissions {:o} on {}",
                        mode,
                        part_path.display()
                    )
                })?;
        }
        #[cfg(not(unix))]
        let _ = executable;

        Ok(())
    })();

    drop(part_file);
    if let Err(err) = stream_res {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }

    if let Err(err) = ensure_valid_parent_and_dest(parent, dest) {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&part_path, dest) {
        let _ = fs::remove_file(&part_path);
        return Err(err).with_context(|| {
            format!(
                "promote verified artifact {} to {}",
                part_path.display(),
                dest.display()
            )
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256_bytes;
    use std::io::Cursor;

    fn sample_manifest_json(url: &str, sha256: &str, max_bytes: u64) -> String {
        format!(
            r#"{{
  "version": 1,
  "artifacts": [
    {{
      "id": "llama-server-darwin-arm64",
      "label": "llama-server macOS arm64",
      "os": "macos",
      "arch": "aarch64",
      "url": "{url}",
      "sha256": "{sha256}",
      "max_bytes": {max_bytes},
      "kind": "server_binary"
    }}
  ]
}}"#
        )
    }

    fn count_part_files(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .count()
    }

    #[test]
    fn manifest_validation_accepts_valid_entry_and_uppercase_hex() {
        let digest = sha256_bytes(b"hello-llama").to_ascii_uppercase();
        let json = sample_manifest_json("https://example.com/llama-server.bin", &digest, 4096);
        let manifest = parse_and_validate_manifest(&json).unwrap();
        assert_eq!(manifest.version, 1);
        assert_eq!(manifest.artifacts.len(), 1);
        assert_eq!(manifest.artifacts[0].kind, ArtifactKind::ServerBinary);
    }

    #[test]
    fn manifest_validation_rejects_http_bad_sha_zero_max_bytes_and_unknown_fields() {
        let good_sha = sha256_bytes(b"ok");

        // Reject http://
        let http_json = sample_manifest_json("http://example.com/a.bin", &good_sha, 1024);
        assert!(parse_and_validate_manifest(&http_json).is_err());

        // Reject bad SHA-256 length
        let short_sha_json = sample_manifest_json("https://example.com/a.bin", "abcd", 1024);
        assert!(parse_and_validate_manifest(&short_sha_json).is_err());

        // Reject non-hex SHA-256 chars
        let non_hex_sha = format!("{}z", &good_sha[..63]);
        let bad_char_json = sample_manifest_json("https://example.com/a.bin", &non_hex_sha, 1024);
        assert!(parse_and_validate_manifest(&bad_char_json).is_err());

        // Reject zero max_bytes
        let zero_bytes_json = sample_manifest_json("https://example.com/a.bin", &good_sha, 0);
        assert!(parse_and_validate_manifest(&zero_bytes_json).is_err());

        // Reject > MAX_ARTIFACT_BYTES
        let over_cap_json = sample_manifest_json(
            "https://example.com/a.bin",
            &good_sha,
            MAX_ARTIFACT_BYTES + 1,
        );
        assert!(parse_and_validate_manifest(&over_cap_json).is_err());

        // Reject unknown fields via deny_unknown_fields
        let unknown_entry_field = format!(
            r#"{{
  "version": 1,
  "artifacts": [
    {{
      "id": "x",
      "label": "x",
      "os": "linux",
      "arch": "x86_64",
      "url": "https://example.com/x",
      "sha256": "{good_sha}",
      "max_bytes": 100,
      "kind": "model_weights",
      "extra": true
    }}
  ]
}}"#
        );
        assert!(parse_and_validate_manifest(&unknown_entry_field).is_err());

        let unknown_top_field = r#"{
  "version": 1,
  "artifacts": [],
  "extra": 123
}"#;
        assert!(parse_and_validate_manifest(unknown_top_field).is_err());

        // Reject userinfo, whitespace, empty host, port 0 in URL
        for bad_url in [
            "https://user@example.com/a.bin",
            "https:///a.bin",
            "https://example.com:0/a.bin",
            "https://example.com/a b.bin",
        ] {
            let bad_url_json = sample_manifest_json(bad_url, &good_sha, 1024);
            assert!(
                parse_and_validate_manifest(&bad_url_json).is_err(),
                "expected error for {bad_url}"
            );
        }
    }

    #[test]
    fn manifest_validation_rejects_empty_fields_and_duplicate_ids() {
        let good_sha = sha256_bytes(b"ok");
        let empty_id = format!(
            r#"{{"version":1,"artifacts":[{{"id":" ","label":"x","os":"macos","arch":"aarch64","url":"https://example.com/a","sha256":"{good_sha}","max_bytes":10,"kind":"model_weights"}}]}}"#
        );
        assert!(parse_and_validate_manifest(&empty_id).is_err());

        let empty_label = format!(
            r#"{{"version":1,"artifacts":[{{"id":"a","label":"","os":"macos","arch":"aarch64","url":"https://example.com/a","sha256":"{good_sha}","max_bytes":10,"kind":"model_weights"}}]}}"#
        );
        assert!(parse_and_validate_manifest(&empty_label).is_err());

        let dup_id = format!(
            r#"{{"version":1,"artifacts":[
                {{"id":"dup","label":"A","os":"macos","arch":"aarch64","url":"https://example.com/a","sha256":"{good_sha}","max_bytes":10,"kind":"server_binary"}},
                {{"id":"dup","label":"B","os":"macos","arch":"aarch64","url":"https://example.com/b","sha256":"{good_sha}","max_bytes":10,"kind":"model_weights"}}
            ]}}"#
        );
        assert!(parse_and_validate_manifest(&dup_id).is_err());
    }

    #[test]
    fn verify_and_install_stream_accepts_matching_digest_and_sets_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"#!/bin/sh\necho ok\n";
        let sha = sha256_bytes(payload);

        let bin_dest = dir.path().join("llama-server");
        verify_and_install_stream(Cursor::new(payload), &bin_dest, &sha, 1024, true).unwrap();
        assert_eq!(fs::read(&bin_dest).unwrap(), payload);
        assert_eq!(count_part_files(dir.path()), 0);
        assert_eq!(
            verify_file_sha256(&bin_dest, &sha.to_ascii_uppercase(), 1024).unwrap(),
            sha
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&bin_dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        let weights_dest = dir.path().join("model.gguf");
        verify_and_install_stream(Cursor::new(payload), &weights_dest, &sha, 1024, false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&weights_dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn verify_and_install_stream_rejects_mismatch_and_oversize_and_deletes_part() {
        let dir = tempfile::tempdir().unwrap();
        let payload = b"some model bytes";
        let wrong_sha = sha256_bytes(b"different bytes");
        let dest = dir.path().join("model.gguf");

        let err =
            verify_and_install_stream(Cursor::new(payload), &dest, &wrong_sha, 1024, false)
                .unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
        assert!(!dest.exists());
        assert_eq!(count_part_files(dir.path()), 0);

        let exact_sha = sha256_bytes(payload);
        let err_over =
            verify_and_install_stream(Cursor::new(payload), &dest, &exact_sha, 4, false)
                .unwrap_err();
        assert!(err_over.to_string().contains("exceeds max_bytes"));
        assert!(!dest.exists());
        assert_eq!(count_part_files(dir.path()), 0);
    }

    #[cfg(unix)]
    #[test]
    fn verify_and_install_stream_and_file_verify_refuse_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_target = dir.path().join("real.bin");
        let payload = b"real";
        let sha = sha256_bytes(payload);
        fs::write(&real_target, payload).unwrap();

        let link_dest = dir.path().join("link.bin");
        symlink(&real_target, &link_dest).unwrap();

        let err_install =
            verify_and_install_stream(Cursor::new(payload), &link_dest, &sha, 1024, true)
                .unwrap_err();
        assert!(err_install.to_string().contains("symlink"));
        assert_eq!(count_part_files(dir.path()), 0);

        let err_file = verify_file_sha256(&link_dest, &sha, 1024).unwrap_err();
        assert!(err_file.to_string().contains("symlink"));

        let real_subdir = dir.path().join("real_dir");
        fs::create_dir_all(&real_subdir).unwrap();
        let link_parent = dir.path().join("link_dir");
        symlink(&real_subdir, &link_parent).unwrap();
        let err_parent = verify_and_install_stream(
            Cursor::new(payload),
            &link_parent.join("out.bin"),
            &sha,
            1024,
            false,
        )
        .unwrap_err();
        assert!(err_parent.to_string().contains("symlink parent"));
    }

    #[test]
    fn load_and_validate_manifest_reads_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.json");
        let sha = sha256_bytes(b"weights");
        let json = sample_manifest_json("https://example.com/model.gguf", &sha, 2048);
        fs::write(&path, json).unwrap();

        let parsed = load_and_validate_manifest(&path).unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(parsed.artifacts[0].sha256, sha);
    }

    #[test]
    fn verify_file_sha256_rejects_mismatch_oversize_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("artifact.bin");
        let payload = b"0123456789";
        let sha = sha256_bytes(payload);
        fs::write(&path, payload).unwrap();

        assert!(verify_file_sha256(&path, &sha, 10).is_ok());
        assert!(verify_file_sha256(&path, &sha, 5).is_err());
        assert!(verify_file_sha256(&path, &sha256_bytes(b"other"), 1024).is_err());
        assert!(verify_file_sha256(&dir.path().join("missing.bin"), &sha, 1024).is_err());
    }
}
