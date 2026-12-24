pub mod claude_code;
pub mod git;

use anyhow::{bail, Context, Result};
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::path::Path;

/// POSIX single-quote escapes an arbitrary string (`'` -> `'\''`).
pub(crate) fn posix_single_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Checks `fs::symlink_metadata(path)`, refusing symlinks without following them.
///
/// Returns `Ok(None)` when `path` does not exist.
pub(crate) fn metadata_rejecting_symlink(path: &Path, label: &str) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink {label}: {}", path.display());
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("inspect {label}: {}", path.display())),
    }
}

/// Extracts UTF-8 path string for shell/hook command rendering.
pub(crate) fn path_as_utf8<'a>(path: &'a Path, label: &str) -> Result<&'a str> {
    path.to_str()
        .with_context(|| format!("{label} path is not valid UTF-8: {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::posix_single_quote;

    #[test]
    fn posix_single_quote_escapes_spaces_and_single_quotes() {
        assert_eq!(posix_single_quote("/usr/bin/aishield"), "'/usr/bin/aishield'");
        assert_eq!(
            posix_single_quote("/opt/my 'test' dir/aishield"),
            "'/opt/my '\\''test'\\'' dir/aishield'"
        );
    }
}
