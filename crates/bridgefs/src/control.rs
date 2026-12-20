//! Control-socket server. `bridge`, `bridge-run`, `bridge-sh` and
//! `bridge-rg` talk to the daemon here; only the daemon talks to the
//! agent. Exec connections stay open and stream messages both ways.

use crate::agent::{AgentConn, ExecEvent};
use crate::state::{DaemonState, ExecRecord};
use bridge_common::control::{ControlMsg, DirListEntry, PsEntry, RouteResponse, StatusInfo};
use bridge_common::{recv_msg, send_msg};
use bridge_proto::{ClientMsg, ExitStatus, FsRequest, FsResponse, ServerMsg, Ts, WinSize};
use bridge_route::{
    RouteInputs, Side, classify_arg_with_exists, cwd_to_client, decide, summarize, to_client, translate_args,
};
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tracing::{debug, warn};

pub fn serve(state: Arc<DaemonState>) {
    let sock = state.config.socket_path();
    if let Some(parent) = sock.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&sock);
    let listener = match UnixListener::bind(&sock) {
        Ok(l) => l,
        Err(e) => {
            warn!(path = %sock.display(), "cannot bind control socket: {e}");
            return;
        }
    };
    // Mode 0600: only the mounting user.
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let state = state.clone();
                std::thread::spawn(move || handle_connection(state, stream));
            }
            Err(e) => {
                debug!("accept error: {e}");
                if state.stopping.load(Ordering::SeqCst) {
                    break;
                }
            }
        }
    }
    let _ = std::fs::remove_file(&sock);
}

fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 { Some(cred.uid) } else { None }
}

fn handle_connection(state: Arc<DaemonState>, mut stream: UnixStream) {
    // Peer UID check (SO_PEERCRED): only the daemon's own user.
    if let Some(uid) = peer_uid(&stream) {
        let me = unsafe { libc::getuid() };
        if uid != me {
            warn!("rejecting control connection from uid {uid}");
            return;
        }
    }
    let Ok(first) = recv_msg(&mut stream) else { return };
    match first {
        ControlMsg::Ping => {
            let _ = send_msg(&mut stream, &ControlMsg::Pong);
        }
        ControlMsg::Status => {
            let _ = send_msg(&mut stream, &ControlMsg::StatusInfo(status_info(&state)));
        }
        ControlMsg::Ps => {
            let _ = send_msg(&mut stream, &ControlMsg::PsList(ps_list(&state)));
        }
        ControlMsg::Route(req) => {
            let _ = send_msg(&mut stream, &ControlMsg::RouteResponse(route(&state, &req)));
        }
        ControlMsg::ExecStart(req) => {
            exec_relay(state, stream, req);
        }
        ControlMsg::TransferPutStart { path, size, mode, mtime, resume_offset } => {
            transfer_put(state, stream, path, size, mode, mtime, resume_offset);
        }
        ControlMsg::TransferGet { path, offset } => {
            transfer_get(state, stream, path, offset);
        }
        ControlMsg::TransferCopyWithin { from, to } => {
            let r = state.agent.copy_within(&from, &to);
            let _ = send_msg(&mut stream, &match r {
                Ok(()) => ControlMsg::TransferOk,
                Err(e) => ControlMsg::Error { message: format!("copy within {from} -> {to} failed: errno {e}") },
            });
        }
        ControlMsg::TransferHashRange { path, offset, len } => {
            let _ = send_msg(&mut stream, &match state.agent.hash_range(&path, offset, len) {
                Ok(h) => ControlMsg::TransferHashResult(h),
                Err(e) => ControlMsg::Error { message: format!("hash range failed: errno {e}") },
            });
        }
        ControlMsg::DirList { path } => {
            match state.agent.fs(FsRequest::Readdir { path: path.clone() }) {
                Ok(FsResponse::Entries(entries)) => {
                    let list: Vec<DirListEntry> = entries.into_iter().map(DirListEntry::from).collect();
                    let _ = send_msg(&mut stream, &ControlMsg::DirListResult(list));
                }
                Ok(_) => {
                    let _ = send_msg(&mut stream, &ControlMsg::Error { message: "unexpected readdir response".into() });
                }
                Err(e) => {
                    let _ = send_msg(&mut stream, &ControlMsg::Error { message: format!("readdir {path} failed: errno {e}") });
                }
            }
        }
        ControlMsg::Logs { run_id } => {
            let path = bridge_common::run_log_path(&run_id);
            match std::fs::read_to_string(&path) {
                Ok(content) => {
                    let _ = send_msg(&mut stream, &ControlMsg::LogsData(content));
                }
                Err(e) => {
                    let _ = send_msg(&mut stream, &ControlMsg::Error { message: format!("no log for {run_id}: {e}") });
                }
            }
        }
        ControlMsg::Umount => {
            let _ = send_msg(&mut stream, &ControlMsg::Pong);
            initiate_umount(state);
        }
        ControlMsg::Shutdown => {
            let _ = send_msg(&mut stream, &ControlMsg::Pong);
            std::process::exit(0);
        }
        other => {
            let _ = send_msg(&mut stream, &ControlMsg::Error {
                message: format!("unexpected first control message: {other:?}"),
            });
        }
    }
}

fn initiate_umount(state: Arc<DaemonState>) {
    state.stopping.store(true, Ordering::SeqCst);
    std::thread::spawn(move || {
        // Grace period for running remote processes, then SIGHUP them.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if state.execs.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        // Remove the socket first so `bridge umount` can observe shutdown
        // even though process::exit skips the serve loop's cleanup.
        let _ = std::fs::remove_file(state.config.socket_path());
        // Unmount via fusermount so the kernel releases the mount, then exit.
        let mount = state.config.mount_path();
        let _ = std::process::Command::new("fusermount3").arg("-u").arg(&mount).status();
        let _ = std::process::Command::new("fusermount").arg("-u").arg(&mount).status();
        std::process::exit(0);
    });
}

pub fn status_info(state: &DaemonState) -> StatusInfo {
    let info = state.agent.agent_info();
    StatusInfo {
        name: state.config.name.clone(),
        host: state.config.connection.host.clone(),
        connected: state.agent.is_connected(),
        exec_mode: state.config.mount.exec_mode.as_str().to_string(),
        mount_path: state.config.mount_path().display().to_string(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        open_files: state.handles.lock().unwrap().len(),
        running: ps_list(state),
        agent_version: info.as_ref().map(|i| i.version),
        agent_arch: info.as_ref().map(|i| i.arch.clone()),
    }
}

fn ps_list(state: &DaemonState) -> Vec<PsEntry> {
    let mut list: Vec<PsEntry> = state.execs.lock().unwrap().values()
        .map(|r| PsEntry {
            run_id: r.run_id.clone(),
            pid: r.pid,
            command: r.command.clone(),
            started_at: r.started_at,
        })
        .collect();
    list.sort_by(|a, b| a.started_at.sec.cmp(&b.started_at.sec));
    list
}

fn host_command_exists(command: &str) -> bool {
    if command.contains('/') {
        return Path::new(command).is_file();
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path_var).any(|dir| {
        let p = dir.join(command);
        p.is_file() && {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&p).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
        }
    })
}

pub fn route(state: &DaemonState, req: &bridge_common::control::RouteRequest) -> RouteResponse {
    let cfg = &state.config;
    let mount = cfg.mount_path();
    let home = bridge_common::home_dir();
    let cwd = Path::new(&req.cwd);
    let exe_path = Path::new(&req.exe_mount_path);
    let is_client_exe = mount.is_dir() || exe_path.starts_with(&mount);
    let exe_client_path = if exe_path.starts_with(&mount) {
        Some(to_client(exe_path, &mount).to_string_lossy().into_owned())
    } else {
        None
    };
    let command = exe_path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let mut arg_sides: Vec<Option<Side>> = Vec::with_capacity(req.args.len());
    for arg in &req.args {
        arg_sides.push(classify_arg_with_exists(arg, cwd, &mount, &home, &|p| p.exists()));
    }
    let cwd_side = if cwd.starts_with(&mount) { Side::Client } else { Side::Host };
    let cwd_client_path = if cwd_side == Side::Client {
        Some(to_client(cwd, &mount).to_string_lossy().into_owned())
    } else {
        None
    };
    let inputs = RouteInputs {
        command: command.clone(),
        client_command_exists: exe_client_path.as_ref().map(|_| true),
        exe_client_path,
        cwd: cwd.to_path_buf(),
        cwd_side,
        cwd_client_path,
        arg_sides: arg_sides.clone(),
        total_size: None,
        tty: req.tty,
        host_command_exists: Some(host_command_exists(&command)),
    };
    let rules = cfg.compiled_rules().unwrap_or_default();
    let result = decide(&inputs, &rules, cfg.routing.default, &cfg.routing.llm.commands, req.forced);
    let mut warnings = Vec::new();
    let (translated_args, cwd_client) = if result.decision == bridge_route::Decision::Remote {
        let translated = translate_args(&req.args, cwd, &mount, &home);
        if cfg.routing.warn_mixed && summarize(&arg_sides) == bridge_route::ArgsSummary::Mixed {
            warnings.push("mixed paths, running on host".to_string());
        }
        for t in &translated {
            if t.needs_warning {
                warnings.push(format!("host path {} is not visible on the client", t.text));
            }
        }
        let (cc, _) = cwd_to_client(cwd, &mount, &cfg.client_home());
        (translated, Some(cc))
    } else {
        if result.decision == bridge_route::Decision::Local && summarize(&arg_sides) == bridge_route::ArgsSummary::Mixed && cfg.routing.warn_mixed {
            warnings.push("mixed paths, running on host".to_string());
        }
        (Vec::new(), None)
    };
    // A stub reached through the mount is always a client executable.
    debug!(
        decision = %result.decision.as_str(),
        rule = ?result.matched_rule,
        exe_client = is_client_exe,
        "routing decision"
    );
    RouteResponse {
        decision: result.decision,
        matched_rule: result.matched_rule,
        steps: result.steps,
        translated_args,
        cwd_client,
        warnings,
    }
}

/// Relay one exec between a control connection and the agent.
fn exec_relay(state: Arc<DaemonState>, mut stream: UnixStream, req: bridge_common::control::ExecStart) {
    let agent: &Arc<AgentConn> = &state.agent;
    let exec_req = ClientMsg::Exec {
        argv: req.argv.clone(),
        cwd: req.cwd.clone(),
        env: req.env.clone(),
        pty: req.pty,
    };
    let session = match agent.exec_start(exec_req) {
        Ok(s) => s,
        Err(e) => {
            let _ = send_msg(&mut stream, &ControlMsg::Error {
                message: format!("failed to start remote process: errno {e}"),
            });
            return;
        }
    };
    let stream_id = session.stream;
    let mut receiver = session.receiver;
    let run_id = state.next_run_id();
    let command = req.argv.join(" ");
    // Inbound thread: control socket -> agent (on a cloned handle).
    let agent_in = agent.clone();
    let mut inbound_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => {
            let _ = send_msg(&mut stream, &ControlMsg::Error { message: "cannot dup control socket".into() });
            return;
        }
    };
    let inbound = std::thread::spawn(move || loop {
        match recv_msg(&mut inbound_stream) {
            Ok(ControlMsg::ExecStdin(data)) => {
                if agent_in.exec_stdin(stream_id, &data).is_err() {
                    return;
                }
            }
            Ok(ControlMsg::ExecStdinEof) => {
                if agent_in.exec_stdin_eof(stream_id).is_err() {
                    return;
                }
            }
            Ok(ControlMsg::ExecSignal(n)) => {
                let _ = agent_in.exec_signal(stream_id, n);
            }
            Ok(ControlMsg::ExecResize(ws)) => {
                let _ = agent_in.exec_resize(stream_id, ws);
            }
            Ok(_) => return,
            Err(_) => return,
        }
    });
    let mut log_file: Option<std::fs::File> = if state.config.output.log_output {
        let dir = bridge_common::runs_dir();
        let _ = std::fs::create_dir_all(&dir);
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(bridge_common::run_log_path(&run_id))
            .ok()
    } else {
        None
    };
    // Outbound: agent events -> control socket. WindowUpdate is sent back
    // after each chunk is handed to bridge-run, keeping the agent's
    // 256 KiB window honest.
    let exit = loop {
        match receiver.recv() {
            Ok(ExecEvent::Started { pid }) => {
                state.execs.lock().unwrap().insert(run_id.clone(), ExecRecord {
                    run_id: run_id.clone(),
                    pid,
                    command: command.clone(),
                    started_at: Ts::now(),
                });
                if send_msg(&mut stream, &ControlMsg::ExecStarted { run_id: run_id.clone(), pid }).is_err() {
                    break ExitStatus::Code(255);
                }
            }
            Ok(ExecEvent::Stdout(data)) => {
                let n = data.len() as u32;
                if let Some(f) = &mut log_file {
                    let _ = f.write_all(&data);
                }
                if send_msg(&mut stream, &ControlMsg::ExecStdout(data)).is_err() {
                    break ExitStatus::Code(255);
                }
                let _ = agent.exec_window_update(stream_id, n);
            }
            Ok(ExecEvent::Stderr(data)) => {
                let n = data.len() as u32;
                if let Some(f) = &mut log_file {
                    let _ = f.write_all(&data);
                }
                if send_msg(&mut stream, &ControlMsg::ExecStderr(data)).is_err() {
                    break ExitStatus::Code(255);
                }
                let _ = agent.exec_window_update(stream_id, n);
            }
            Ok(ExecEvent::Exit(status)) => break status,
            Ok(ExecEvent::Error(e)) => {
                let _ = send_msg(&mut stream, &ControlMsg::Error {
                    message: format!("remote process failed: errno {e}"),
                });
                break ExitStatus::Code(255);
            }
            Err(_) => {
                // Agent connection dropped: bridge-run exits 255.
                let _ = send_msg(&mut stream, &ControlMsg::Error {
                    message: format!("connection to {} lost", state.config.connection.host),
                });
                break ExitStatus::Code(255);
            }
        }
    };
    state.execs.lock().unwrap().remove(&run_id);
    // Closing the control connection makes the inbound thread exit on
    // its next read; join briefly so it doesn't linger.
    let _ = std::thread::Builder::new().spawn(move || {
        let _ = inbound.join();
    });
    let _ = send_msg(&mut stream, &ControlMsg::ExecExit(exit));
}

/// Streamed Put: the sender first asks about an existing `.bridge-part`,
/// then streams chunks, then finalises with the whole-file BLAKE3 hash.
fn transfer_put(state: Arc<DaemonState>, mut stream: UnixStream, path: String, size: u64, mode: u32, mtime: Option<Ts>, resume_offset: Option<u64>) {
    let (stream_id, existing_size, existing_hash) = match state.agent.put_start(&path, size, mode, mtime, resume_offset) {
        Ok(v) => v,
        Err(e) => {
            let _ = send_msg(&mut stream, &ControlMsg::Error { message: format!("put start failed: errno {e}") });
            return;
        }
    };
    let _ = send_msg(&mut stream, &ControlMsg::TransferPutStarted {
        existing_size,
        existing_hash,
    });
    loop {
        match recv_msg(&mut stream) {
            Ok(ControlMsg::TransferPutChunk { offset, data }) => {
                if let Err(e) = state.agent.put_chunk(stream_id, offset, &data) {
                    let _ = send_msg(&mut stream, &ControlMsg::Error { message: format!("put chunk failed: errno {e}") });
                    return;
                }
            }
            Ok(ControlMsg::TransferPutEnd { hash }) => {
                match state.agent.put_end_wait(stream_id, &hash) {
                    Ok(()) => {
                        let _ = send_msg(&mut stream, &ControlMsg::TransferOk);
                    }
                    Err(e) => {
                        let _ = send_msg(&mut stream, &ControlMsg::Error { message: format!("put finalise failed: errno {e}") });
                    }
                }
                return;
            }
            Ok(_) => return,
            Err(_) => return,
        }
    }
}

fn transfer_get(state: Arc<DaemonState>, mut stream: UnixStream, path: String, offset: u64) {
    let mut rx = match state.agent.get(&path, offset) {
        Ok(r) => r,
        Err(e) => {
            let _ = send_msg(&mut stream, &ControlMsg::Error { message: format!("get failed: errno {e}") });
            return;
        }
    };
    loop {
        match rx.recv() {
            Ok(ServerMsg::GetChunk { offset, data }) => {
                if send_msg(&mut stream, &ControlMsg::TransferGetChunk { offset, data }).is_err() {
                    return;
                }
            }
            Ok(ServerMsg::GetEnd { hash, mode, mtime }) => {
                let _ = send_msg(&mut stream, &ControlMsg::TransferGetEnd { hash, mode, mtime });
                return;
            }
            Ok(ServerMsg::TransferErr(e)) => {
                let _ = send_msg(&mut stream, &ControlMsg::Error { message: format!("get failed: errno {e}") });
                return;
            }
            Ok(_) => {}
            Err(_) => {
                let _ = send_msg(&mut stream, &ControlMsg::Error { message: "connection to client lost".into() });
                return;
            }
        }
    }
}
