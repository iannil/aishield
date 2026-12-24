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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralPcAuditDir {
    pub label: &'static str,
    pub path: PathBuf,
}

/// Returns OS-appropriate user-level directories to audit for general PC hygiene
/// without creating or mutating any directory on disk.
pub fn general_pc_audit_dirs() -> Vec<GeneralPcAuditDir> {
    let mut out = Vec::new();
    let home = dirs::home_dir();
    let downloads = dirs::download_dir().or_else(|| home.as_ref().map(|h| h.join("Downloads")));
    let config = dirs::config_dir().or_else(|| home.as_ref().map(|h| h.join(".config")));

    #[cfg(target_os = "macos")]
    {
        if let Some(ref home) = home {
            out.push(GeneralPcAuditDir {
                label: "LaunchAgents",
                path: home.join("Library").join("LaunchAgents"),
            });
        }
        if let Some(downloads) = downloads {
            out.push(GeneralPcAuditDir {
                label: "Downloads",
                path: downloads,
            });
        }
        let app_support = dirs::config_dir()
            .or_else(|| home.as_ref().map(|h| h.join("Library").join("Application Support")));
        if let Some(app_support) = app_support {
            out.push(GeneralPcAuditDir {
                label: "ChromeExtensions",
                path: app_support
                    .join("Google")
                    .join("Chrome")
                    .join("Default")
                    .join("Extensions"),
            });
            out.push(GeneralPcAuditDir {
                label: "EdgeExtensions",
                path: app_support
                    .join("Microsoft Edge")
                    .join("Default")
                    .join("Extensions"),
            });
        }
        let _ = config;
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(ref config) = config {
            out.push(GeneralPcAuditDir {
                label: "SystemdUser",
                path: config.join("systemd").join("user"),
            });
            out.push(GeneralPcAuditDir {
                label: "XdgAutostart",
                path: config.join("autostart"),
            });
        }
        if let Some(downloads) = downloads {
            out.push(GeneralPcAuditDir {
                label: "Downloads",
                path: downloads,
            });
        }
        if let Some(config) = config {
            out.push(GeneralPcAuditDir {
                label: "ChromeExtensions",
                path: config
                    .join("google-chrome")
                    .join("Default")
                    .join("Extensions"),
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or(config);
        if let Some(appdata) = appdata {
            out.push(GeneralPcAuditDir {
                label: "Startup",
                path: appdata
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup"),
            });
        }
        if let Some(downloads) = downloads {
            out.push(GeneralPcAuditDir {
                label: "Downloads",
                path: downloads,
            });
        }
        let local_appdata = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(dirs::data_local_dir);
        if let Some(local_appdata) = local_appdata {
            out.push(GeneralPcAuditDir {
                label: "ChromeExtensions",
                path: local_appdata
                    .join("Google")
                    .join("Chrome")
                    .join("User Data")
                    .join("Default")
                    .join("Extensions"),
            });
            out.push(GeneralPcAuditDir {
                label: "EdgeExtensions",
                path: local_appdata
                    .join("Microsoft")
                    .join("Edge")
                    .join("User Data")
                    .join("Default")
                    .join("Extensions"),
            });
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = config;
        if let Some(downloads) = downloads {
            out.push(GeneralPcAuditDir {
                label: "Downloads",
                path: downloads,
            });
        }
    }

    out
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

    #[test]
    fn general_pc_audit_dirs_returns_os_expected_labels_without_creating_dirs() {
        let dirs = general_pc_audit_dirs();
        let labels: Vec<&str> = dirs.iter().map(|d| d.label).collect();
        assert!(labels.contains(&"Downloads"));
        #[cfg(target_os = "macos")]
        {
            assert!(labels.contains(&"LaunchAgents"));
            assert!(labels.contains(&"ChromeExtensions"));
            assert!(labels.contains(&"EdgeExtensions"));
        }
        #[cfg(target_os = "linux")]
        {
            assert!(labels.contains(&"SystemdUser"));
            assert!(labels.contains(&"XdgAutostart"));
            assert!(labels.contains(&"ChromeExtensions"));
        }
        #[cfg(target_os = "windows")]
        {
            assert!(labels.contains(&"Startup"));
            assert!(labels.contains(&"ChromeExtensions"));
            assert!(labels.contains(&"EdgeExtensions"));
        }
    }
}
