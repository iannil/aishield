use anyhow::{Context, Result};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub quarantine_dir: PathBuf,
}

impl AppPaths {
    /// Returns the OS-local Unix domain socket path inside `data_dir`.
    pub fn socket_path(&self) -> PathBuf {
        self.data_dir.join("aishield.sock")
    }
}

pub fn default_app_paths() -> Result<AppPaths> {
    let base = dirs::data_local_dir().context("unable to resolve OS local data directory")?;
    let data_dir = base.join("aishield");
    Ok(AppPaths {
        db_path: data_dir.join("aishield.db"),
        quarantine_dir: data_dir.join("quarantine"),
        data_dir,
    })
}

pub fn agent_watch_dirs() -> Vec<PathBuf> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    vec![
        home.join(".claude").join("skills"),
        home.join(".agents").join("skills"),
        home.join(".cursor"),
        home.join(".codex"),
        home.join(".windsurf"),
    ]
}

pub fn sensitive_path_markers() -> &'static [&'static str] {
    &[
        "google/chrome",
        "google\\chrome",
        "mozilla/firefox",
        "mozilla\\firefox",
        "login data",
        "cookies.sqlite",
        "local extension settings",
        "nkbihfbeogaeaoehlefnkodbefgpgknn", // MetaMask extension ID
        "phantom",
        ".ssh/id_",
        ".aws/credentials",
        "steam/config",
        "roblox",
        "/mnt/c/users",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_paths_live_under_aishield_dir() {
        let p = default_app_paths().expect("app paths");
        assert!(p.data_dir.ends_with("aishield"));
        assert_eq!(p.db_path.parent(), Some(p.data_dir.as_path()));
        assert_eq!(p.quarantine_dir.parent(), Some(p.data_dir.as_path()));
        assert_eq!(p.socket_path().parent(), Some(p.data_dir.as_path()));
        assert!(p.socket_path().ends_with("aishield.sock"));
    }

    #[test]
    fn watch_dirs_include_claude_and_agents_skills() {
        let dirs = agent_watch_dirs();
        assert!(dirs.iter().any(|d| d.ends_with(".claude/skills") || d.ends_with(r".claude\skills")));
        assert!(dirs.iter().any(|d| d.ends_with(".agents/skills") || d.ends_with(r".agents\skills")));
    }
}
