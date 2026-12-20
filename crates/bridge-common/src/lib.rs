//! Shared host-side code: configuration, well-known paths, logging and
//! the daemon control-socket protocol.

pub mod config;
pub mod control;
pub mod paths;
pub mod transfer;

pub use config::{
    Config, ConfigError, Env, ExecMode, Llm, Mount, Output, Routing, Transport, UidMap,
    config_path, find_containing, load_all,
};
pub use control::{ControlMsg, DirListEntry, ExecStart, PsEntry, RouteRequest, RouteResponse, StatusInfo, connect, request, recv_msg, send_msg};
pub use transfer::{copy_within, dir_list, get_file, put_file, remote_exec_status};
pub use paths::{
    config_dir, expand_tilde, home_dir, log_file_path, run_log_path, runs_dir, socket_path, state_dir,
};

/// Initialise tracing: `BRIDGEFS_LOG` (e.g. `debug`) overrides the default
/// `info` filter. Output goes to stderr so program stdout stays clean.
pub fn init_logging() {
    let filter = std::env::var("BRIDGEFS_LOG").unwrap_or_else(|_| "info".to_string());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .with_writer(std::io::stderr)
        .try_init();
}
