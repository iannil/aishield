pub mod fs_sec;
pub mod paths;
pub mod wsl;

pub use fs_sec::{ensure_within_root, harden_quarantined_file};
pub use paths::{agent_watch_dirs, default_app_paths, sensitive_path_markers, AppPaths};
pub use wsl::is_wsl_windows_drive_path;
