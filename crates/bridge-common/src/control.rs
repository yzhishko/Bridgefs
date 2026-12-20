//! Host-side control-socket protocol. Everything on the host except the
//! daemon talks to it through this: `bridge`, `bridge-run`, `bridge-sh`
//! and `bridge-rg`.
//!
//! Framing: a 4-byte big-endian length followed by a `postcard` encoding
//! of a [`ControlMsg`]. A request/response exchange is one message each;
//! exec and transfer operations keep the connection open and stream
//! further messages until `ExecExit` / `TransferGetEnd` / `Error`.

use bridge_proto::{DirEntry, ExitStatus, FsResponse, Ts, WinSize};
use bridge_route::{Decision, Side, TranslatedArg};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteRequest {
    /// Mount path of the executable (argv[0] as seen on the host).
    pub exe_mount_path: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub tty: bool,
    pub forced: Option<Side>,
    /// Host environment, unfiltered; the daemon filters it.
    pub env: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteResponse {
    pub decision: Decision,
    pub matched_rule: Option<String>,
    pub steps: Vec<String>,
    /// Only populated for `Remote` decisions.
    pub translated_args: Vec<TranslatedArg>,
    /// Only populated for `Remote` decisions.
    pub cwd_client: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecStart {
    pub argv: Vec<String>,
    pub cwd: String,
    pub env: Vec<(String, String)>,
    pub pty: Option<WinSize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatusInfo {
    pub name: String,
    pub host: String,
    pub connected: bool,
    pub exec_mode: String,
    pub mount_path: String,
    pub uptime_secs: u64,
    pub open_files: usize,
    pub running: Vec<PsEntry>,
    pub agent_version: Option<u32>,
    pub agent_arch: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PsEntry {
    pub run_id: String,
    pub pid: u32,
    pub command: String,
    pub started_at: Ts,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ControlMsg {
    Ping,
    Status,
    Ps,
    Route(RouteRequest),
    RouteResponse(RouteResponse),
    ExecStart(ExecStart),
    ExecStarted { run_id: String, pid: u32 },
    ExecStdin(Vec<u8>),
    ExecStdinEof,
    ExecSignal(i32),
    ExecResize(WinSize),
    ExecStdout(Vec<u8>),
    ExecStderr(Vec<u8>),
    ExecExit(ExitStatus),
    Pong,
    StatusInfo(StatusInfo),
    PsList(Vec<PsEntry>),
    Error { message: String },
    // Transfers (daemon relays these to the agent).
    TransferPutStart { path: String, size: u64, mode: u32, mtime: Option<Ts>, resume_offset: Option<u64> },
    TransferPutStarted { existing_size: u64, existing_hash: Option<String> },
    TransferPutChunk { offset: u64, data: Vec<u8> },
    TransferPutEnd { hash: String },
    TransferGet { path: String, offset: u64 },
    TransferGetChunk { offset: u64, data: Vec<u8> },
    TransferGetEnd { hash: String, mode: u32, mtime: Option<Ts> },
    TransferCopyWithin { from: String, to: String },
    TransferHashRange { path: String, offset: u64, len: u64 },
    TransferHashResult(String),
    TransferOk,
    DirList { path: String },
    DirListResult(Vec<DirListEntry>),
    Logs { run_id: String },
    LogsData(String),
    Umount,
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DirListEntry {
    pub name: String,
    /// Re-use the wire `FsResponse`-adjacent shape: kind as a string plus size.
    pub kind: String,
    pub size: u64,
    pub mode: u32,
}

impl From<DirEntry> for DirListEntry {
    fn from(e: DirEntry) -> Self {
        use bridge_proto::FileKind;
        let kind = match e.entry.kind {
            FileKind::Regular => "regular",
            FileKind::Directory => "directory",
            FileKind::Symlink => "symlink",
            FileKind::BlockDevice => "block-device",
            FileKind::CharDevice => "char-device",
            FileKind::Fifo => "fifo",
            FileKind::Socket => "socket",
            FileKind::Unknown => "unknown",
        }
        .to_string();
        DirListEntry { name: e.name, kind, size: e.entry.size, mode: e.entry.mode }
    }
}

/// Absolute path a daemon's mount name maps to, for error messages.
pub fn describe_socket(name: &str) -> String {
    crate::paths::socket_path(name).display().to_string()
}

pub fn send_msg(stream: &mut UnixStream, msg: &ControlMsg) -> io::Result<()> {
    let payload = postcard::to_allocvec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > bridge_proto::MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "control message too large"));
    }
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()
}

pub fn recv_msg(stream: &mut UnixStream) -> io::Result<ControlMsg> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len > bridge_proto::MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "control frame too large"));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    postcard::from_bytes(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn connect(name: &str) -> io::Result<UnixStream> {
    UnixStream::connect(crate::paths::socket_path(name))
}

pub fn connect_path(path: &PathBuf) -> io::Result<UnixStream> {
    UnixStream::connect(path)
}

/// One-shot request/response: send `msg`, read one reply, propagate
/// `Error` replies as `Err`.
pub fn request(name: &str, msg: &ControlMsg) -> io::Result<ControlMsg> {
    let mut s = connect(name)?;
    send_msg(&mut s, msg)?;
    let reply = recv_msg(&mut s)?;
    if let ControlMsg::Error { message } = &reply {
        return Err(io::Error::new(io::ErrorKind::Other, message.clone()));
    }
    Ok(reply)
}

/// Re-exported so callers don't need `bridge-proto` for the statfs shape.
pub type _FsResponseAlias = FsResponse;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_msg_round_trip() {
        let msgs = vec![
            ControlMsg::Ping,
            ControlMsg::Route(RouteRequest {
                exe_mount_path: "/home/me/client/usr/bin/ls".into(),
                args: vec!["-la".into()],
                cwd: "/home/me/client".into(),
                tty: true,
                forced: None,
                env: vec![("TERM".into(), "xterm".into())],
            }),
            ControlMsg::ExecStart(ExecStart {
                argv: vec!["/usr/bin/ls".into()],
                cwd: "/".into(),
                env: vec![],
                pty: Some(WinSize { rows: 24, cols: 80, xpixel: 0, ypixel: 0 }),
            }),
            ControlMsg::ExecStdout(b"out".to_vec()),
            ControlMsg::ExecExit(ExitStatus::Signal(2)),
            ControlMsg::TransferPutStart { path: "/tmp/x".into(), size: 1, mode: 0o644, mtime: None, resume_offset: None },
            ControlMsg::TransferGetEnd { hash: "h".into(), mode: 0o644, mtime: None },
            ControlMsg::Error { message: "boom".into() },
        ];
        for m in msgs {
            let payload = postcard::to_allocvec(&m).unwrap();
            let back: ControlMsg = postcard::from_bytes(&payload).unwrap();
            assert_eq!(back, m);
        }
    }
}
