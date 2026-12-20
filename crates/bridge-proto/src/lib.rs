//! Wire protocol between the host daemon (`bridgefs`) and the client agent
//! (`bridged`).
//!
//! Framing (spec §Agent and protocol): a 4-byte big-endian length, a 4-byte
//! big-endian stream ID, then a `postcard` encoding of a [`ClientMsg`] or
//! [`ServerMsg`]. The length counts only the encoded message bytes. Stream 0
//! is the control stream; filesystem requests use odd stream IDs chosen by the
//! daemon (the stream ID doubles as the request ID); each exec gets its own
//! stream. Maximum frame size is 1 MiB.

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::time::SystemTime;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const CONTROL_STREAM: u32 = 0;
/// Exec streams send at most this much before waiting for a `WindowUpdate`.
pub const EXEC_WINDOW: usize = 256 * 1024;
/// Streamed-transfer chunk size. Must stay well under `MAX_FRAME`:
/// a chunk frame carries the postcard envelope (discriminant, offset,
/// length) on top of the data, so a 1 MiB chunk would exceed the frame
/// cap and be silently dropped by the agent's sender.
pub const TRANSFER_CHUNK: usize = 256 * 1024;

/// Terminal size, forwarded with `Exec` and `Resize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WinSize {
    pub rows: u16,
    pub cols: u16,
    pub xpixel: u16,
    pub ypixel: u16,
}

/// File type as reported by the agent (mirrors the FUSE kinds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileKind {
    Regular,
    Directory,
    Symlink,
    BlockDevice,
    CharDevice,
    Fifo,
    Socket,
    Unknown,
}

impl FileKind {
    pub fn from_mode(mode: u32) -> FileKind {
        match mode & 0o170000 {
            0o100000 => FileKind::Regular,
            0o040000 => FileKind::Directory,
            0o120000 => FileKind::Symlink,
            0o060000 => FileKind::BlockDevice,
            0o020000 => FileKind::CharDevice,
            0o010000 => FileKind::Fifo,
            0o140000 => FileKind::Socket,
            _ => FileKind::Unknown,
        }
    }
    pub fn mode_bits(self) -> u32 {
        match self {
            FileKind::Regular => 0o100000,
            FileKind::Directory => 0o040000,
            FileKind::Symlink => 0o120000,
            FileKind::BlockDevice => 0o060000,
            FileKind::CharDevice => 0o020000,
            FileKind::Fifo => 0o010000,
            FileKind::Socket => 0o140000,
            FileKind::Unknown => 0,
        }
    }
}

/// A timestamp as seconds + nanoseconds since the Unix epoch (may be negative
/// for pre-epoch times; the agent clamps those to 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Ts {
    pub sec: i64,
    pub nsec: u32,
}

impl Ts {
    pub fn now() -> Ts {
        match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => Ts { sec: d.as_secs() as i64, nsec: d.subsec_nanos() },
            Err(e) => {
                let d = e.duration();
                Ts { sec: -(d.as_secs() as i64), nsec: d.subsec_nanos() }
            }
        }
    }
    pub fn from_system_time(t: SystemTime) -> Ts {
        match t.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => Ts { sec: d.as_secs() as i64, nsec: d.subsec_nanos() },
            Err(e) => {
                let d = e.duration();
                Ts { sec: -(d.as_secs() as i64), nsec: d.subsec_nanos() }
            }
        }
    }
    pub fn to_system_time(self) -> SystemTime {
        if self.sec >= 0 {
            SystemTime::UNIX_EPOCH + std::time::Duration::new(self.sec as u64, self.nsec)
        } else {
            SystemTime::UNIX_EPOCH - std::time::Duration::new((-self.sec) as u64, self.nsec)
        }
    }
}

/// Metadata for one client file, returned with every lookup/getattr entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub ino: u64,
    pub dev: u64,
    pub kind: FileKind,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub blocks: u64,
    pub blksize: u32,
    pub rdev: u32,
    pub atime: Ts,
    pub mtime: Ts,
    pub ctime: Ts,
}

/// One filesystem request, daemon -> agent. Path is always a client path.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FsRequest {
    Lookup { path: String },
    Getattr { path: String },
    /// `atime`/`mtime` of `None` means "leave unchanged"; `now` is encoded as
    /// a sentinel handled by the agent via `set_times_now` flags below.
    Setattr {
        path: String,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<Ts>,
        mtime: Option<Ts>,
        atime_now: bool,
        mtime_now: bool,
    },
    Readdir { path: String },
    Open { path: String, flags: i32 },
    Read { path: String, fh: u64, offset: u64, size: u32 },
    Write { path: String, fh: u64, offset: u64, data: Vec<u8> },
    Create { path: String, mode: u32 },
    Flush { path: String, fh: u64 },
    Fsync { path: String, fh: u64, datasync: bool },
    Release { path: String, fh: u64 },
    Unlink { path: String },
    Rename { from: String, to: String, flags: u32 },
    Mkdir { path: String, mode: u32 },
    Rmdir { path: String },
    Symlink { target: String, linkpath: String },
    Readlink { path: String },
    Link { old: String, new: String },
    Statfs { path: String },
    Fallocate { path: String, fh: u64, offset: i64, length: i64, mode: i32 },
    Getxattr { path: String, name: String, size: u32 },
    Setxattr { path: String, name: String, value: Vec<u8>, flags: u32 },
    Listxattr { path: String, size: u32 },
    Removexattr { path: String, name: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FsResponse {
    Entry(Entry),
    /// For `Open`/`Create`: the agent handle. For `Read`: data. For `Readdir`:
    /// entries.
    Opened { fh: u64 },
    Data(Vec<u8>),
    Entries(Vec<DirEntry>),
    Target(String),
    Written(u32),
    Statfs {
        blocks: u64,
        free_blocks: u64,
        avail_blocks: u64,
        files: u64,
        free_files: u64,
        bsize: u32,
        namelen: u32,
    },
    Ok,
    /// Used by `Create` when the caller wants the new entry back.
    Created(Entry),
    /// For `Getxattr`/`Listxattr`: value bytes, or the NUL-joined name
    /// list. A short buffer yields `Err(libc::ERANGE)` from the agent.
    XattrData(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub entry: Entry,
}

/// Exit status of a remote process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitStatus {
    Code(i32),
    Signal(i32),
}

/// Daemon -> agent messages.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ClientMsg {
    Hello { version: u32, caps: Vec<String> },
    Ping,
    Fs(FsRequest),
    /// Start a process on the exec stream. `env` is an ordered list of
    /// `(name, value)` pairs, already filtered by the host.
    Exec { argv: Vec<String>, cwd: String, env: Vec<(String, String)>, pty: Option<WinSize> },
    Stdin(Vec<u8>),
    StdinEof,
    Signal(i32),
    Resize(WinSize),
    WindowUpdate(u32),
    // Transfers
    PutStart { path: String, size: u64, mode: u32, mtime: Option<Ts>, resume_offset: Option<u64> },
    PutChunk { offset: u64, data: Vec<u8> },
    PutEnd { hash: String },
    Get { path: String, offset: u64 },
    CopyWithin { from: String, to: String },
    HashRange { path: String, offset: u64, len: u64 },
}

/// Agent -> daemon messages.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ServerMsg {
    HelloResp { version: u32, caps: Vec<String>, arch: String, os: String, uid: u32 },
    Pong,
    FsResult(Result<FsResponse, i32>),
    Started { pid: u32 },
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(ExitStatus),
    /// Agent -> daemon credit return (for Get streams); the daemon mainly
    /// sends `WindowUpdate`, but keep the symmetric variant for completeness.
    WindowUpdate(u32),
    /// Answer to `PutStart`: size and BLAKE3 hash of an existing
    /// `.bridge-part` file (if any), so the sender can resume.
    PutStarted { existing_size: u64, existing_hash: Option<String> },
    GetChunk { offset: u64, data: Vec<u8> },
    /// `hash` covers only the bytes streamed from `offset`; `mode` and
    /// `mtime` describe the whole source file so the receiver can
    /// restore them (cp -p / default umask handling).
    GetEnd { hash: String, mode: u32, mtime: Option<Ts> },
    TransferOk,
    TransferErr(i32),
    HashResult(String),
    /// v2 watch notification (not produced in v1).
    Changed { path: String, kind: String },
}

/// Decode errors surfaced by the frame layer.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("frame length {0} exceeds maximum {MAX_FRAME}")]
    TooLarge(usize),
    #[error("postcard decode error: {0}")]
    Decode(#[from] postcard::Error),
    #[error("unexpected end of stream")]
    Eof,
}

pub fn encode_frame<W: Write>(w: &mut W, stream: u32, payload: &[u8]) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(payload.len()));
    }
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(&stream.to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

pub fn decode_frame<R: Read>(r: &mut R) -> Result<(u32, Vec<u8>), FrameError> {
    let mut hdr = [0u8; 4];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(FrameError::Eof),
        Err(e) => return Err(FrameError::Io(e)),
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut stream = [0u8; 4];
    r.read_exact(&mut stream)?;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok((u32::from_be_bytes(stream), payload))
}

pub fn encode_client(stream: u32, msg: &ClientMsg, w: &mut impl Write) -> Result<(), FrameError> {
    encode_frame(w, stream, &postcard::to_allocvec(msg)?)
}
pub fn decode_client(payload: &[u8]) -> Result<ClientMsg, FrameError> {
    Ok(postcard::from_bytes(payload)?)
}
pub fn encode_server(stream: u32, msg: &ServerMsg, w: &mut impl Write) -> Result<(), FrameError> {
    encode_frame(w, stream, &postcard::to_allocvec(msg)?)
}
pub fn decode_server(payload: &[u8]) -> Result<ServerMsg, FrameError> {
    Ok(postcard::from_bytes(payload)?)
}

/// Capability names advertised in `Hello`.
pub const CAP_PTY: &str = "pty";
pub const CAP_COPY_WITHIN: &str = "copy_within";
pub const CAP_TRANSFER: &str = "transfer";
pub const CAP_WATCH: &str = "watch";

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_round_trip() {
        let mut buf = Vec::new();
        let msg = ClientMsg::Fs(FsRequest::Lookup { path: "/etc/hosts".into() });
        encode_client(7, &msg, &mut buf).unwrap();
        let (stream, payload) = decode_frame(&mut Cursor::new(&buf)).unwrap();
        assert_eq!(stream, 7);
        assert_eq!(decode_client(&payload).unwrap(), msg);
    }

    #[test]
    fn server_msg_round_trips() {
        let msgs = vec![
            ServerMsg::HelloResp { version: 1, caps: vec!["pty".into()], arch: "x86_64".into(), os: "linux".into(), uid: 1000 },
            ServerMsg::Pong,
            ServerMsg::FsResult(Ok(FsResponse::Entry(Entry {
                ino: 42, dev: 1, kind: FileKind::Regular, mode: 0o100644, nlink: 1, uid: 1000, gid: 1000,
                size: 3, blocks: 0, blksize: 4096, rdev: 0, atime: Ts::default(), mtime: Ts::default(), ctime: Ts::default(),
            }))),
            ServerMsg::FsResult(Err(2)),
            ServerMsg::Started { pid: 123 },
            ServerMsg::Stdout(b"hi".to_vec()),
            ServerMsg::Stderr(b"oops".to_vec()),
            ServerMsg::Exit(ExitStatus::Code(3)),
            ServerMsg::Exit(ExitStatus::Signal(9)),
            ServerMsg::GetChunk { offset: 5, data: vec![1, 2] },
            ServerMsg::GetEnd { hash: "abc".into(), mode: 0o644, mtime: None },
            ServerMsg::TransferOk,
            ServerMsg::HashResult("deadbeef".into()),
            ServerMsg::WindowUpdate(128),
        ];
        for m in msgs {
            let mut buf = Vec::new();
            encode_server(3, &m, &mut buf).unwrap();
            let (s, p) = decode_frame(&mut Cursor::new(&buf)).unwrap();
            assert_eq!(s, 3);
            assert_eq!(decode_server(&p).unwrap(), m);
        }
    }

    #[test]
    fn client_exec_and_transfer_round_trip() {
        let msgs = vec![
            ClientMsg::Hello { version: 1, caps: vec!["pty".into()] },
            ClientMsg::Ping,
            ClientMsg::Exec { argv: vec!["/bin/true".into()], cwd: "/".into(), env: vec![("TERM".into(), "xterm".into())], pty: Some(WinSize { rows: 24, cols: 80, xpixel: 0, ypixel: 0 }) },
            ClientMsg::Stdin(b"data".to_vec()),
            ClientMsg::StdinEof,
            ClientMsg::Signal(2),
            ClientMsg::Resize(WinSize { rows: 40, cols: 120, xpixel: 0, ypixel: 0 }),
            ClientMsg::PutStart { path: "/tmp/x".into(), size: 10, mode: 0o644, mtime: None, resume_offset: None },
            ClientMsg::PutChunk { offset: 0, data: vec![1] },
            ClientMsg::PutEnd { hash: "h".into() },
            ClientMsg::Get { path: "/tmp/x".into(), offset: 0 },
            ClientMsg::CopyWithin { from: "/a".into(), to: "/b".into() },
            ClientMsg::HashRange { path: "/a".into(), offset: 0, len: 4 },
        ];
        for m in msgs {
            let mut buf = Vec::new();
            encode_client(1, &m, &mut buf).unwrap();
            let (s, p) = decode_frame(&mut Cursor::new(&buf)).unwrap();
            assert_eq!(s, 1);
            assert_eq!(decode_client(&p).unwrap(), m);
        }
    }

    #[test]
    fn oversized_frame_rejected() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_FRAME + 1) as u32).to_be_bytes());
        assert!(matches!(decode_frame(&mut Cursor::new(&buf)), Err(FrameError::TooLarge(_))));
    }

    #[test]
    fn file_kind_mode_round_trip() {
        for k in [FileKind::Regular, FileKind::Directory, FileKind::Symlink, FileKind::Fifo, FileKind::Socket] {
            assert_eq!(FileKind::from_mode(k.mode_bits()), k);
        }
    }
}
