pub mod alerts;
pub mod managed_llm;
pub mod protocol;
pub mod server;
pub mod watcher;

pub use alerts::{AlertQueue, MAX_PENDING_ALERTS};
pub use managed_llm::{
    ManagedLlmConfig, ManagedLlmState, ManagedLlmStatus, ManagedLlmSupervisor, DEFAULT_IDLE_TIMEOUT,
};
pub use protocol::{AlertAction, DaemonRequest, DaemonResponse, PendingAlert};
pub use server::{send_request, start_daemon, DaemonConfig, DaemonHandle};
pub use watcher::{
    is_watch_relevant_path, start_watcher, Debouncer, WatcherHandle, DEFAULT_DEBOUNCE,
};
