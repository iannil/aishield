pub mod fs_sec;
pub mod ipc;
pub mod paths;
pub mod wsl;

pub use fs_sec::{ensure_within_root, harden_quarantined_file};
pub use ipc::{
    connect as ipc_connect, default_ipc_endpoint, read_frame_bounded, write_frame, IpcEndpoint,
    IpcServer, IpcStream, MAX_IPC_FRAME_BYTES,
};
pub use paths::{
    agent_watch_dirs, default_app_paths, general_pc_audit_dirs, sensitive_path_markers, AppPaths,
    GeneralPcAuditDir,
};
pub use wsl::is_wsl_windows_drive_path;
