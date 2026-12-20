//! Streamed host<->client file transfer over the control socket
//! (spec §File transfer): 1 MiB chunks, `.bridge-part` + BLAKE3
//! verification, resume from a matching partial file.

use crate::config::Config;
use crate::control::{ControlMsg, DirListEntry, connect, recv_msg, send_msg};
use std::io::Write;
use std::path::Path;

pub fn file_hash(path: &Path) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    Ok(blake3::hash(&data).to_hex().to_string())
}

fn hash_prefix(path: &Path, len: u64) -> Result<String, String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("opening {}: {e}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = f.read(&mut buf[..want]).map_err(|e| format!("reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Host file -> client file, with resume. `mtime` is sent so the agent
/// can restore it on finalise.
pub fn put_file(cfg: &Config, host_src: &Path, client_dest: &str) -> Result<(), String> {
    let meta = std::fs::metadata(host_src).map_err(|e| format!("stat {}: {e}", host_src.display()))?;
    let size = meta.len();
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    };
    let mtime = std::fs::metadata(host_src)
        .and_then(|m| m.modified())
        .ok()
        .map(bridge_proto::Ts::from_system_time);
    let whole_hash = file_hash(host_src)?;

    // Probe for an existing partial file.
    let (existing_size, existing_hash) = {
        let mut s = connect(&cfg.name).map_err(|e| e.to_string())?;
        send_msg(&mut s, &ControlMsg::TransferPutStart {
            path: client_dest.into(), size, mode, mtime, resume_offset: None,
        }).map_err(|e| e.to_string())?;
        match recv_msg(&mut s).map_err(|e| e.to_string())? {
            ControlMsg::TransferPutStarted { existing_size, existing_hash } => (existing_size, existing_hash),
            ControlMsg::Error { message } => return Err(message),
            other => return Err(format!("unexpected probe reply: {other:?}")),
        }
    };
    let mut resume: u64 = 0;
    if existing_size > 0 && existing_size <= size {
        if let Some(hash) = &existing_hash {
            if hash_prefix(host_src, existing_size).ok().as_deref() == Some(hash.as_str()) {
                resume = existing_size;
            }
        }
    }
    let mut s = connect(&cfg.name).map_err(|e| e.to_string())?;
    send_msg(&mut s, &ControlMsg::TransferPutStart {
        path: client_dest.into(), size, mode, mtime,
        resume_offset: if resume > 0 { Some(resume) } else { None },
    }).map_err(|e| e.to_string())?;
    match recv_msg(&mut s).map_err(|e| e.to_string())? {
        ControlMsg::TransferPutStarted { .. } => {}
        ControlMsg::Error { message } => return Err(message),
        other => return Err(format!("unexpected put reply: {other:?}")),
    }
    let mut f = std::fs::File::open(host_src).map_err(|e| format!("opening {}: {e}", host_src.display()))?;
    use std::io::Seek;
    f.seek(std::io::SeekFrom::Start(resume)).map_err(|e| e.to_string())?;
    let mut offset = resume;
    let mut buf = vec![0u8; bridge_proto::TRANSFER_CHUNK];
    use std::io::Read;
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        send_msg(&mut s, &ControlMsg::TransferPutChunk { offset, data: buf[..n].to_vec() }).map_err(|e| e.to_string())?;
        offset += n as u64;
    }
    send_msg(&mut s, &ControlMsg::TransferPutEnd { hash: whole_hash }).map_err(|e| e.to_string())?;
    match recv_msg(&mut s).map_err(|e| e.to_string())? {
        ControlMsg::TransferOk => Ok(()),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("unexpected put-end reply: {other:?}")),
    }
}

/// Client file -> host file. Downloads to `<dest>.bridge-part` and renames
/// on success (an existing dest is never truncated on failure). If a
/// `.bridge-part` from an interrupted run exists, its prefix is verified
/// against the client's `TransferHashRange` and the download resumes at
/// its end. `preserve` (cp -p) restores mode + mtime exactly; otherwise
/// the mode is masked by the umask, like GNU cp.
pub fn get_file(cfg: &Config, client_src: &str, host_dest: &Path, preserve: bool) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = host_dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
        }
    }
    let mut part = host_dest.as_os_str().to_os_string();
    part.push(".bridge-part");
    let part = Path::new(&part);

    // Resume only when the partial prefix hashes identically on both sides.
    let mut resume: u64 = 0;
    if let Ok(meta) = std::fs::metadata(part) {
        if meta.len() > 0 {
            let local_hash = hash_prefix(part, meta.len());
            let client_hash = {
                let mut s = connect(&cfg.name).map_err(|e| e.to_string())?;
                send_msg(&mut s, &ControlMsg::TransferHashRange { path: client_src.into(), offset: 0, len: meta.len() })
                    .map_err(|e| e.to_string())?;
                match recv_msg(&mut s).map_err(|e| e.to_string())? {
                    ControlMsg::TransferHashResult(h) => Ok(h),
                    ControlMsg::Error { message } => Err(message),
                    other => Err(format!("unexpected hash-range reply: {other:?}")),
                }
            };
            if matches!((&local_hash, &client_hash), (Ok(a), Ok(b)) if a == b) {
                resume = meta.len();
            } else {
                let _ = std::fs::remove_file(part);
            }
        }
    }

    let mut s = connect(&cfg.name).map_err(|e| e.to_string())?;
    send_msg(&mut s, &ControlMsg::TransferGet { path: client_src.into(), offset: resume }).map_err(|e| e.to_string())?;
    let mut out = if resume > 0 {
        let mut f = std::fs::OpenOptions::new().append(true).open(part)
            .map_err(|e| format!("opening {}: {e}", part.display()))?;
        f.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
        f
    } else {
        std::fs::File::create(part).map_err(|e| format!("creating {}: {e}", part.display()))?
    };
    let mut hasher = blake3::Hasher::new();
    let (mode, mtime) = loop {
        match recv_msg(&mut s).map_err(|e| e.to_string())? {
            ControlMsg::TransferGetChunk { data, .. } => {
                out.write_all(&data).map_err(|e| e.to_string())?;
                hasher.update(&data);
            }
            ControlMsg::TransferGetEnd { hash, mode, mtime } => {
                out.flush().map_err(|e| e.to_string())?;
                drop(out);
                let actual = hasher.finalize().to_hex().to_string();
                if actual != hash {
                    let _ = std::fs::remove_file(part);
                    return Err(format!("hash mismatch for {client_src}: expected {hash}, got {actual}"));
                }
                break (mode, mtime);
            }
            ControlMsg::Error { message } => {
                return Err(message); // keep .bridge-part for resume
            }
            other => return Err(format!("unexpected get reply: {other:?}")),
        }
    };
    std::fs::rename(part, host_dest).map_err(|e| format!("renaming {}: {e}", part.display()))?;
    // GNU cp: new file gets source mode minus umask unless -p.
    let apply = if preserve { mode & 0o7777 } else { mode & !0o022 & 0o7777 };
    let _ = std::fs::set_permissions(host_dest, std::fs::Permissions::from_mode(apply));
    if preserve {
        if let Some(mtime) = mtime {
            let _ = std::fs::File::open(host_dest)
                .and_then(|f| f.set_modified(mtime.to_system_time()));
        }
    }
    Ok(())
}

pub fn copy_within(cfg: &Config, from: &str, to: &str) -> Result<(), String> {
    let mut s = connect(&cfg.name).map_err(|e| e.to_string())?;
    send_msg(&mut s, &ControlMsg::TransferCopyWithin { from: from.into(), to: to.into() }).map_err(|e| e.to_string())?;
    match recv_msg(&mut s).map_err(|e| e.to_string())? {
        ControlMsg::TransferOk => Ok(()),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("unexpected copy reply: {other:?}")),
    }
}

pub fn dir_list(cfg: &Config, path: &str) -> Result<Vec<DirListEntry>, String> {
    let mut s = connect(&cfg.name).map_err(|e| e.to_string())?;
    send_msg(&mut s, &ControlMsg::DirList { path: path.into() }).map_err(|e| e.to_string())?;
    match recv_msg(&mut s).map_err(|e| e.to_string())? {
        ControlMsg::DirListResult(list) => Ok(list),
        ControlMsg::Error { message } => Err(message),
        other => Err(format!("unexpected dir-list reply: {other:?}")),
    }
}

/// Run a command on the client, discarding output, returning its exit
/// code. Used for `mv` source deletion and metadata queries.
pub fn remote_exec_status(cfg: &Config, argv: &[String], cwd: &str) -> Result<i32, String> {
    let mut s = connect(&cfg.name).map_err(|e| e.to_string())?;
    send_msg(&mut s, &ControlMsg::ExecStart(crate::control::ExecStart {
        argv: argv.to_vec(),
        cwd: cwd.into(),
        env: vec![],
        pty: None,
    })).map_err(|e| e.to_string())?;
    loop {
        match recv_msg(&mut s).map_err(|e| e.to_string())? {
            ControlMsg::ExecStarted { .. } | ControlMsg::ExecStdout(_) | ControlMsg::ExecStderr(_) => {}
            ControlMsg::ExecExit(status) => {
                return Ok(match status {
                    bridge_proto::ExitStatus::Code(c) => c,
                    bridge_proto::ExitStatus::Signal(n) => 128 + n,
                });
            }
            ControlMsg::Error { message } => return Err(message),
            _ => {}
        }
    }
}
