use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::{metadata_rejecting_symlink, path_as_utf8, posix_single_quote};

const BEGIN_MARKER: &str = "# BEGIN aishield-hook";
const END_MARKER: &str = "# END aishield-hook";
const TARGET_HOOKS: [&str; 2] = ["post-checkout", "post-merge"];

/// Installs AIShield git hooks (`post-checkout`, `post-merge`) idempotently into `repo_path`.
///
/// Preserves existing user script content, refuses symlinked `.git`, `.git/hooks`, or hook
/// files, and sets `0o755` permissions on Unix.
pub fn install_git_hooks(repo_path: &Path, aishield_bin: &Path) -> Result<Vec<PathBuf>> {
    let hooks_dir = validated_hooks_dir(repo_path, true)?;
    let bin_str = path_as_utf8(aishield_bin, "aishield binary")?;
    let quoted_bin = posix_single_quote(bin_str);

    let mut installed = Vec::with_capacity(TARGET_HOOKS.len());
    for hook_name in TARGET_HOOKS {
        let hook_path = hooks_dir.join(hook_name);
        if let Some(meta) = metadata_rejecting_symlink(&hook_path, "git hook")? {
            if !meta.is_file() {
                bail!("git hook path is not a regular file: {}", hook_path.display());
            }
        }

        let existing = if hook_path.exists() {
            fs::read_to_string(&hook_path)
                .with_context(|| format!("read git hook {}", hook_path.display()))?
        } else {
            String::new()
        };

        let (base, _) = strip_marked_block(&existing);
        let block = render_hook_block(hook_name, &quoted_bin);
        let updated = if base.trim().is_empty() {
            format!("#!/bin/sh\n\n{block}\n")
        } else {
            let trimmed = base.trim_end_matches('\n');
            format!("{trimmed}\n\n{block}\n")
        };

        fs::write(&hook_path, updated)
            .with_context(|| format!("write git hook {}", hook_path.display()))?;
        set_executable_permissions(&hook_path)?;
        installed.push(hook_path);
    }

    Ok(installed)
}

/// Removes AIShield's marked block from `.git/hooks/{post-checkout,post-merge}`.
///
/// Deletes a hook file only when nothing meaningful remains besides shebang and whitespace.
/// Returns the number of hook files modified or deleted.
pub fn uninstall_git_hooks(repo_path: &Path) -> Result<usize> {
    let hooks_dir = validated_hooks_dir(repo_path, false)?;
    if !hooks_dir.exists() {
        return Ok(0);
    }

    let mut count = 0;
    for hook_name in TARGET_HOOKS {
        let hook_path = hooks_dir.join(hook_name);
        let Some(meta) = metadata_rejecting_symlink(&hook_path, "git hook")? else {
            continue;
        };
        if !meta.is_file() {
            bail!("git hook path is not a regular file: {}", hook_path.display());
        }

        let content = fs::read_to_string(&hook_path)
            .with_context(|| format!("read git hook {}", hook_path.display()))?;
        let (remaining, changed) = strip_marked_block(&content);
        if !changed {
            continue;
        }
        if has_meaningful_content(&remaining) {
            let normalized = format!("{}\n", remaining.trim_end_matches('\n'));
            fs::write(&hook_path, normalized)
                .with_context(|| format!("write git hook {}", hook_path.display()))?;
        } else {
            fs::remove_file(&hook_path)
                .with_context(|| format!("remove git hook {}", hook_path.display()))?;
        }
        count += 1;
    }

    Ok(count)
}

fn validated_hooks_dir(repo_path: &Path, create_if_missing: bool) -> Result<PathBuf> {
    let git_dir = repo_path.join(".git");
    match metadata_rejecting_symlink(&git_dir, ".git")? {
        Some(meta) => {
            if !meta.is_dir() {
                bail!(".git path is not a directory: {}", git_dir.display());
            }
        }
        None => {
            if create_if_missing {
                bail!(
                    "not a git repository (missing .git directory): {}",
                    repo_path.display()
                );
            }
        }
    }

    let hooks_dir = git_dir.join("hooks");
    if let Some(meta) = metadata_rejecting_symlink(&hooks_dir, ".git/hooks directory")? {
        if !meta.is_dir() {
            bail!(".git/hooks path is not a directory: {}", hooks_dir.display());
        }
    } else if create_if_missing {
        fs::create_dir_all(&hooks_dir)
            .with_context(|| format!("create hooks dir {}", hooks_dir.display()))?;
    }

    Ok(hooks_dir)
}

fn render_hook_block(hook_name: &str, quoted_bin: &str) -> String {
    let rev_guard_and_range = match hook_name {
        "post-checkout" => {
            r#"if [ "${3:-1}" = "1" ] && [ -n "${1:-}" ] && [ -n "${2:-}" ] && [ "$1" != "0000000000000000000000000000000000000000" ]; then
  _aishield_prev="$1"
  _aishield_new="$2"
else
  _aishield_prev=""
  _aishield_new=""
fi"#
        }
        _ => {
            r#"_aishield_prev='HEAD@{1}'
_aishield_new='HEAD'"#
        }
    };

    format!(
        r#"{BEGIN_MARKER}
_aishield_bin={quoted_bin}
{rev_guard_and_range}
if [ -n "$_aishield_prev" ] && [ -n "$_aishield_new" ] && command -v git >/dev/null 2>&1; then
  git diff --name-only "$_aishield_prev" "$_aishield_new" -- \
    ':(glob)**/SKILL.md' ':(glob)**/CLAUDE.md' ':(glob)**/AGENTS.md' ':(glob)**/.cursorrules' ':(glob)**/.windsurfrules' ':(glob)**/mcp.json' ':(glob)**/.mcp.json' ':(glob)**/package.json' \
    2>/dev/null | while IFS= read -r _aishield_file; do
    [ -f "$_aishield_file" ] || continue
    "$_aishield_bin" scan "$_aishield_file" --no-store >/dev/null 2>&1 || \
      echo "[aishield] warning: review $_aishield_file before running" >&2
  done
fi
{END_MARKER}"#
    )
}

fn strip_marked_block(content: &str) -> (String, bool) {
    let mut kept = Vec::new();
    let mut pending = Vec::new();
    let mut inside = false;
    let mut changed = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == BEGIN_MARKER {
            if inside {
                kept.append(&mut pending);
            }
            inside = true;
            pending.push(line);
            continue;
        }
        if inside {
            pending.push(line);
            if trimmed == END_MARKER {
                inside = false;
                pending.clear();
                changed = true;
            }
            continue;
        }
        kept.push(line);
    }

    if !changed {
        return (content.to_string(), false);
    }
    if inside {
        kept.extend(pending);
    }
    (kept.join("\n"), true)
}

fn has_meaningful_content(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with("#!")
    })
}

#[cfg(unix)]
fn set_executable_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut perms = fs::metadata(path)
        .with_context(|| format!("stat git hook {}", path.display()))?
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)
        .with_context(|| format!("chmod 0755 {}", path.display()))
}

#[cfg(not(unix))]
fn set_executable_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn git_install_and_uninstall_preserve_existing_hook_script() {
        let dir = tempdir().unwrap();
        let hooks_dir = dir.path().join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).unwrap();

        let post_checkout = hooks_dir.join("post-checkout");
        let user_script = "#!/bin/sh\necho \"existing user hook\"\n";
        fs::write(&post_checkout, user_script).unwrap();

        let bin = Path::new("/tmp/my 'aishield' dir/aishield");
        let installed = install_git_hooks(dir.path(), bin).unwrap();
        assert_eq!(installed.len(), 2);

        let after_first_checkout = fs::read_to_string(&post_checkout).unwrap();
        assert!(after_first_checkout.contains("echo \"existing user hook\""));
        assert!(after_first_checkout.contains(BEGIN_MARKER));
        assert!(after_first_checkout.contains(END_MARKER));
        assert!(after_first_checkout.contains("'/tmp/my '\\''aishield'\\'' dir/aishield'"));

        // Second install is idempotent.
        install_git_hooks(dir.path(), bin).unwrap();
        assert_eq!(
            after_first_checkout,
            fs::read_to_string(&post_checkout).unwrap()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&post_checkout).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        let removed = uninstall_git_hooks(dir.path()).unwrap();
        assert_eq!(removed, 2);

        // User script is preserved; AIShield-only post-merge hook file is deleted.
        let post_checkout_after_uninstall = fs::read_to_string(&post_checkout).unwrap();
        assert_eq!(post_checkout_after_uninstall, user_script);
        assert!(!hooks_dir.join("post-merge").exists());

        // Second uninstall is a no-op.
        assert_eq!(uninstall_git_hooks(dir.path()).unwrap(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn git_install_refuses_symlink_hook() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let hooks_dir = dir.path().join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).unwrap();

        let victim = dir.path().join("victim.sh");
        fs::write(&victim, "#!/bin/sh\necho victim\n").unwrap();
        symlink(&victim, hooks_dir.join("post-checkout")).unwrap();

        let err = install_git_hooks(dir.path(), Path::new("/usr/local/bin/aishield")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");

        // Also refuse symlinked .git/hooks directory.
        let dir2 = tempdir().unwrap();
        let real_hooks = dir2.path().join("real-hooks");
        fs::create_dir_all(&real_hooks).unwrap();
        fs::create_dir_all(dir2.path().join(".git")).unwrap();
        symlink(&real_hooks, dir2.path().join(".git").join("hooks")).unwrap();

        let dir_err =
            install_git_hooks(dir2.path(), Path::new("/usr/local/bin/aishield")).unwrap_err();
        assert!(dir_err.to_string().contains("symlink"), "{dir_err}");
    }

    #[test]
    fn git_install_requires_existing_git_directory() {
        let dir = tempdir().unwrap();
        let err =
            install_git_hooks(dir.path(), Path::new("/usr/local/bin/aishield")).unwrap_err();
        assert!(err.to_string().contains(".git"), "{err}");
        assert!(!dir.path().join(".git").exists());
    }

    #[test]
    fn git_strip_marked_block_preserves_unpaired_begin_marker() {
        let unpaired = "#!/bin/sh\necho before\n# BEGIN aishield-hook\necho user tail\n";
        let (stripped, changed) = strip_marked_block(unpaired);
        assert!(!changed);
        assert_eq!(stripped, unpaired);

        let dir = tempdir().unwrap();
        let hooks_dir = dir.path().join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let post_checkout = hooks_dir.join("post-checkout");
        fs::write(&post_checkout, unpaired).unwrap();

        let removed = uninstall_git_hooks(dir.path()).unwrap();
        assert_eq!(removed, 0);
        assert_eq!(fs::read_to_string(&post_checkout).unwrap(), unpaired);
    }

    #[test]
    fn git_hook_block_includes_nested_glob_pathspecs_and_dot_mcp_json() {
        let block = render_hook_block("post-checkout", "'/usr/local/bin/aishield'");
        for expected in [
            "':(glob)**/SKILL.md'",
            "':(glob)**/CLAUDE.md'",
            "':(glob)**/AGENTS.md'",
            "':(glob)**/.cursorrules'",
            "':(glob)**/.windsurfrules'",
            "':(glob)**/mcp.json'",
            "':(glob)**/.mcp.json'",
            "':(glob)**/package.json'",
        ] {
            assert!(block.contains(expected), "missing {expected} in:\n{block}");
        }
    }
}
