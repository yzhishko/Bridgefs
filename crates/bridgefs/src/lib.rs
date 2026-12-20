//! `bridgefs` — the host daemon: FUSE mount, SSH/stdio agent transport
//! and the local control socket. See `bridgefs --help` / the spec's
//! Architecture section.

pub mod agent;
pub mod control;
pub mod fs;
pub mod state;

use anyhow::{Context, Result};
use bridge_common::{Config, ExecMode};
use fuser::{MountOption, spawn_mount2};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

/// Entry point for the daemon binary.
pub fn run(config_path: &PathBuf, name: &str) -> Result<()> {
    bridge_common::init_logging();
    let mut config = Config::load_file(config_path).with_context(|| {
        format!("loading config for {name}")
    })?;
    config.name = name.to_string();
    config.validate()?;
    let mount = config.mount_path();
    std::fs::create_dir_all(&mount)
        .with_context(|| format!("creating mount point {}", mount.display()))?;

    let agent = agent::AgentConn::start(&config);
    // Wait briefly for the first Hello so a bad agent/SSH setup fails
    // fast instead of mounting a dead filesystem.
    for _ in 0..50 {
        if agent.is_connected() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !agent.is_connected() {
        anyhow::bail!(
            "could not connect to agent on {} (check SSH and that `bridge install-agent` was run)",
            config.connection.host
        );
    }
    info!(
        host = %config.connection.host,
        mount = %mount.display(),
        exec_mode = %config.mount.exec_mode.as_str(),
        "agent connected"
    );

    let state = Arc::new(state::DaemonState::new(config.clone(), agent));
    std::thread::spawn({
        let state = state.clone();
        move || control::serve(state)
    });

    let mut options = vec![
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::NoAtime,
        MountOption::FSName(format!("bridgefs:{}", config.name)),
    ];
    if config.mount.allow_other {
        options.push(MountOption::AllowOther);
    }
    // Deliberately no DefaultPermissions: the agent's EACCES/EPERM are
    // authoritative (spec §Ownership and permissions).
    let _ = ExecMode::Auto; // (kept for documentation; mode is in state)
    info!("mounting at {} (exec mode: {})", mount.display(), config.mount.exec_mode.as_str());
    let session = match spawn_mount2(fs::BridgeFs::new(state.clone()), &mount, &options) {
        Ok(s) => s,
        Err(e) => {
            if config.connection.transport == bridge_common::Transport::Stdio {
                // Loopback/testing without /dev/fuse: serve the control
                // socket only, so `bridge exec` / `cp` / `status` still work.
                tracing::warn!("FUSE mount failed ({e}); continuing control-only (stdio transport)");
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    if state.stopping.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                }
                return Ok(());
            }
            return Err(e).with_context(|| format!("mounting FUSE at {}", mount.display()));
        }
    };
    // Block until unmounted (fusermount -u) or SIGTERM handling exits us.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        if state.stopping.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
    }
    drop(session);
    Ok(())
}
