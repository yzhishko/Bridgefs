//! Synchronous client for the agent. One reader thread owns the child
//! process lifecycle (spawn -> Hello -> dispatch -> reconnect with
//! backoff); FUSE handlers and control threads use blocking calls that
//! wait on channels. No tokio here: FUSE runs on its own threads.

use bridge_common::Config;
use bridge_proto::*;
use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, info, warn};

#[derive(Clone, Debug)]
pub struct AgentInfo {
    pub version: u32,
    pub caps: Vec<String>,
    pub arch: String,
    pub uid: u32,
}

#[derive(Clone, Debug)]
pub enum ExecEvent {
    Started { pid: u32 },
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(ExitStatus),
    Error(i32),
}

pub struct ExecSession {
    pub stream: u32,
    pub receiver: std::sync::mpsc::Receiver<ExecEvent>,
}

struct Shared {
    writer: Mutex<Option<ChildStdin>>,
    connected: AtomicBool,
    next_odd: AtomicU32,
    next_even: AtomicU32,
    fs_pending: Mutex<HashMap<u32, std::sync::mpsc::Sender<Result<FsResponse, i32>>>>,
    exec_sessions: Mutex<HashMap<u32, std::sync::mpsc::Sender<ExecEvent>>>,
    transfer_sessions: Mutex<HashMap<u32, std::sync::mpsc::Sender<ServerMsg>>>,
    control_pending: Mutex<HashMap<u32, std::sync::mpsc::Sender<ServerMsg>>>,
    agent_info: Mutex<Option<AgentInfo>>,
}

impl Shared {
    fn alloc(&self, odd: bool) -> u32 {
        if odd {
            let v = self.next_odd.fetch_add(2, Ordering::SeqCst);
            v
        } else {
            let v = self.next_even.fetch_add(2, Ordering::SeqCst);
            v
        }
    }
    fn send_frame(&self, stream: u32, payload: &[u8]) -> Result<(), i32> {
        let mut w = self.writer.lock().unwrap();
        let Some(stdin) = w.as_mut() else {
            return Err(libc::ENOTCONN);
        };
        stdin
            .write_all(&(payload.len() as u32).to_be_bytes())
            .and_then(|()| stdin.write_all(&stream.to_be_bytes()))
            .and_then(|()| stdin.write_all(payload))
            .and_then(|()| stdin.flush())
            .map_err(|_| libc::EIO)
    }
    fn send_client(&self, stream: u32, msg: &ClientMsg) -> Result<(), i32> {
        let payload = postcard::to_allocvec(msg).map_err(|_| libc::EIO)?;
        if payload.len() > MAX_FRAME {
            return Err(libc::E2BIG);
        }
        self.send_frame(stream, &payload)
    }
    fn clear_sessions(&self) {
        // Dropping senders wakes every waiter with a disconnect error.
        self.fs_pending.lock().unwrap().clear();
        self.exec_sessions.lock().unwrap().clear();
        self.transfer_sessions.lock().unwrap().clear();
        self.control_pending.lock().unwrap().clear();
        self.connected.store(false, Ordering::SeqCst);
        *self.writer.lock().unwrap() = None;
    }
    fn wait_connected(&self, timeout: Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            if self.connected.load(Ordering::SeqCst) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.connected.load(Ordering::SeqCst)
    }
}

pub struct AgentConn {
    shared: Arc<Shared>,
    io_timeout: Duration,
}

impl AgentConn {
    pub fn start(config: &Config) -> Arc<AgentConn> {
        let shared = Arc::new(Shared {
            writer: Mutex::new(None),
            connected: AtomicBool::new(false),
            next_odd: AtomicU32::new(1),
            next_even: AtomicU32::new(2),
            fs_pending: Mutex::new(HashMap::new()),
            exec_sessions: Mutex::new(HashMap::new()),
            transfer_sessions: Mutex::new(HashMap::new()),
            control_pending: Mutex::new(HashMap::new()),
            agent_info: Mutex::new(None),
        });
        let conn = Arc::new(AgentConn {
            io_timeout: Duration::from_millis(config.connection.io_timeout_ms),
            shared: shared.clone(),
        });
        let cfg = config.clone();
        std::thread::Builder::new()
            .name("agent-reader".into())
            .spawn(move || reader_loop(shared, &cfg))
            .expect("spawn agent reader thread");
        conn
    }

    pub fn is_connected(&self) -> bool {
        self.shared.connected.load(Ordering::SeqCst)
    }
    pub fn agent_info(&self) -> Option<AgentInfo> {
        self.shared.agent_info.lock().unwrap().clone()
    }
    pub fn ping(&self) -> Result<(), i32> {
        if !self.shared.wait_connected(Duration::from_secs(2)) {
            return Err(libc::ENOTCONN);
        }
        let stream = CONTROL_STREAM;
        let (tx, rx) = std::sync::mpsc::channel();
        self.shared.control_pending.lock().unwrap().insert(stream, tx);
        if let Err(e) = self.shared.send_client(stream, &ClientMsg::Ping) {
            self.shared.control_pending.lock().unwrap().remove(&stream);
            return Err(e);
        }
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(ServerMsg::Pong) => Ok(()),
            _ => Err(libc::EIO),
        }
    }

    /// One filesystem request. Waits for a reconnect up to `io_timeout`,
    /// then fails with `EIO`; new calls while disconnected fail at once
    /// with `ENOTCONN` only after that wait expires (spec §Connection
    /// loss: in-flight calls wait, then EIO).
    pub fn fs(&self, req: FsRequest) -> Result<FsResponse, i32> {
        if !self.shared.wait_connected(self.io_timeout) {
            return Err(libc::ENOTCONN);
        }
        let stream = self.shared.alloc(true);
        let (tx, rx) = std::sync::mpsc::channel();
        self.shared.fs_pending.lock().unwrap().insert(stream, tx);
        if let Err(e) = self.shared.send_client(stream, &ClientMsg::Fs(req)) {
            self.shared.fs_pending.lock().unwrap().remove(&stream);
            return Err(e);
        }
        match rx.recv_timeout(self.io_timeout) {
            Ok(Ok(resp)) => { debug!("fs {stream} ok: {resp:?}"); Ok(resp) }
            Ok(Err(e)) => { debug!("fs {stream} agent errno {e}"); Err(e) }
            Err(e) => {
                debug!("fs {stream} wait failed: {e}");
                self.shared.fs_pending.lock().unwrap().remove(&stream);
                Err(libc::EIO)
            }
        }
    }

    pub fn exec_start(&self, req: ClientMsg) -> Result<ExecSession, i32> {
        if !self.shared.wait_connected(Duration::from_secs(5)) {
            return Err(libc::ENOTCONN);
        }
        let stream = self.shared.alloc(false);
        let (tx, rx) = std::sync::mpsc::channel();
        self.shared.exec_sessions.lock().unwrap().insert(stream, tx);
        if let Err(e) = self.shared.send_client(stream, &req) {
            self.shared.exec_sessions.lock().unwrap().remove(&stream);
            return Err(e);
        }
        Ok(ExecSession { stream, receiver: rx })
    }

    fn exec_msg(&self, stream: u32, msg: &ClientMsg) -> Result<(), i32> {
        self.shared.send_client(stream, msg)
    }
    pub fn exec_stdin(&self, stream: u32, data: &[u8]) -> Result<(), i32> {
        self.exec_msg(stream, &ClientMsg::Stdin(data.to_vec()))
    }
    pub fn exec_stdin_eof(&self, stream: u32) -> Result<(), i32> {
        self.exec_msg(stream, &ClientMsg::StdinEof)
    }
    pub fn exec_signal(&self, stream: u32, sig: i32) -> Result<(), i32> {
        self.exec_msg(stream, &ClientMsg::Signal(sig))
    }
    pub fn exec_resize(&self, stream: u32, ws: WinSize) -> Result<(), i32> {
        self.exec_msg(stream, &ClientMsg::Resize(ws))
    }
    pub fn exec_window_update(&self, stream: u32, n: u32) -> Result<(), i32> {
        self.exec_msg(stream, &ClientMsg::WindowUpdate(n))
    }

    /// Start a Put. Returns the agent's view of any existing
    /// `.bridge-part` (size + hash) so the sender can resume.
    pub fn put_start(&self, path: &str, size: u64, mode: u32, mtime: Option<Ts>, resume_offset: Option<u64>)
        -> Result<(u32, u64, Option<String>), i32>
    {
        if !self.shared.wait_connected(Duration::from_secs(5)) {
            return Err(libc::ENOTCONN);
        }
        let stream = self.shared.alloc(false);
        let (tx, rx) = std::sync::mpsc::channel();
        self.shared.transfer_sessions.lock().unwrap().insert(stream, tx);
        self.shared.send_client(stream, &ClientMsg::PutStart { path: path.into(), size, mode, mtime, resume_offset })?;
        match rx.recv_timeout(self.io_timeout) {
            Ok(ServerMsg::PutStarted { existing_size, existing_hash }) => {
                Ok((stream, existing_size, existing_hash))
            }
            Ok(ServerMsg::TransferErr(e)) => {
                self.shared.transfer_sessions.lock().unwrap().remove(&stream);
                Err(e)
            }
            _ => {
                self.shared.transfer_sessions.lock().unwrap().remove(&stream);
                Err(libc::EIO)
            }
        }
    }
    pub fn put_chunk(&self, stream: u32, offset: u64, data: &[u8]) -> Result<(), i32> {
        self.shared.send_client(stream, &ClientMsg::PutChunk { offset, data: data.to_vec() })
    }
    /// PutEnd, waiting for the agent's verdict (hash check + rename).
    pub fn put_end_wait(&self, stream: u32, hash: &str) -> Result<(), i32> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.shared.transfer_sessions.lock().unwrap().insert(stream, tx);
        self.shared.send_client(stream, &ClientMsg::PutEnd { hash: hash.into() })?;
        match rx.recv_timeout(self.io_timeout) {
            Ok(ServerMsg::TransferOk) => Ok(()),
            Ok(ServerMsg::TransferErr(e)) => Err(e),
            _ => {
                self.shared.transfer_sessions.lock().unwrap().remove(&stream);
                Err(libc::EIO)
            }
        }
    }
    pub fn get(&self, path: &str, offset: u64) -> Result<std::sync::mpsc::Receiver<ServerMsg>, i32> {
        if !self.shared.wait_connected(Duration::from_secs(5)) {
            return Err(libc::ENOTCONN);
        }
        let stream = self.shared.alloc(false);
        let (tx, rx) = std::sync::mpsc::channel();
        self.shared.transfer_sessions.lock().unwrap().insert(stream, tx);
        self.shared.send_client(stream, &ClientMsg::Get { path: path.into(), offset })?;
        Ok(rx)
    }
    pub fn copy_within(&self, from: &str, to: &str) -> Result<(), i32> {
        if !self.shared.wait_connected(Duration::from_secs(5)) {
            return Err(libc::ENOTCONN);
        }
        let stream = self.shared.alloc(false);
        let (tx, rx) = std::sync::mpsc::channel();
        self.shared.transfer_sessions.lock().unwrap().insert(stream, tx);
        self.shared.send_client(stream, &ClientMsg::CopyWithin { from: from.into(), to: to.into() })?;
        match rx.recv_timeout(self.io_timeout) {
            Ok(ServerMsg::TransferOk) => Ok(()),
            Ok(ServerMsg::TransferErr(e)) => Err(e),
            _ => {
                self.shared.transfer_sessions.lock().unwrap().remove(&stream);
                Err(libc::EIO)
            }
        }
    }
    pub fn hash_range(&self, path: &str, offset: u64, len: u64) -> Result<String, i32> {
        if !self.shared.wait_connected(Duration::from_secs(5)) {
            return Err(libc::ENOTCONN);
        }
        let stream = self.shared.alloc(false);
        let (tx, rx) = std::sync::mpsc::channel();
        self.shared.transfer_sessions.lock().unwrap().insert(stream, tx);
        self.shared.send_client(stream, &ClientMsg::HashRange { path: path.into(), offset, len })?;
        match rx.recv_timeout(self.io_timeout) {
            Ok(ServerMsg::HashResult(h)) => Ok(h),
            Ok(ServerMsg::TransferErr(e)) => Err(e),
            _ => {
                self.shared.transfer_sessions.lock().unwrap().remove(&stream);
                Err(libc::EIO)
            }
        }
    }
}

fn spawn_process(config: &Config) -> Result<(Child, ChildStdin, ChildStdout), std::io::Error> {
    let mut cmd = match config.connection.transport {
        bridge_common::Transport::Stdio => {
            let mut c = Command::new(config.agent_path_local());
            c.args(["serve", "--stdio", "--root", &config.connection.remote_root]);
            c
        }
        bridge_common::Transport::Ssh => {
            let mut c = Command::new("ssh");
            c.args(["-T", "-o", "ServerAliveInterval=15"]);
            for opt in &config.connection.ssh_options {
                c.args(["-o", opt]);
            }
            c.arg(&config.connection.host);
            c.arg(&config.connection.agent_path);
            c.args(["serve", "--stdio"]);
            if config.connection.remote_root != "/" {
                c.args(["--root", &config.connection.remote_root]);
            }
            c
        }
    };
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdin = child.stdin.take().expect("stdin piped");
    let stdout = child.stdout.take().expect("stdout piped");
    if let Some(stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let reader = std::io::BufReader::new(stderr);
            for line in reader.lines() {
                match line {
                    Ok(l) => debug!(target: "agent", "{l}"),
                    Err(_) => break,
                }
            }
        });
    }
    Ok((child, stdin, stdout))
}

fn read_frame(stdout: &mut ChildStdout) -> Result<Option<(u32, Vec<u8>)>, std::io::Error> {
    let mut hdr = [0u8; 8];
    match stdout.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(hdr[..4].try_into().unwrap()) as usize;
    let stream = u32::from_be_bytes(hdr[4..].try_into().unwrap());
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut payload = vec![0u8; len];
    stdout.read_exact(&mut payload)?;
    Ok(Some((stream, payload)))
}

fn reader_loop(shared: Arc<Shared>, config: &Config) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match spawn_process(config) {
            Err(e) => {
                warn!("failed to start agent transport: {e}; retrying in {backoff:?}");
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
            Ok((mut child, mut stdin, mut stdout)) => {
                // Handshake before dispatching anything.
                let hello = ClientMsg::Hello { version: PROTOCOL_VERSION, caps: vec![CAP_PTY.into(), CAP_TRANSFER.into()] };
                let ok = (|| -> std::io::Result<()> {
                    let payload = postcard::to_allocvec(&hello).map_err(std::io::Error::other)?;
                    stdin.write_all(&(payload.len() as u32).to_be_bytes())?;
                    stdin.write_all(&CONTROL_STREAM.to_be_bytes())?;
                    stdin.write_all(&payload)?;
                    stdin.flush()?;
                    let Some((_, payload)) = read_frame(&mut stdout)? else {
                        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "agent closed during hello"));
                    };
                    match decode_server(&payload).map_err(std::io::Error::other)? {
                        ServerMsg::HelloResp { version, caps, arch, os: _, uid } => {
                            if version / 10 != PROTOCOL_VERSION / 10 {
                                warn!("agent protocol version {version} != daemon {PROTOCOL_VERSION}; refusing");
                                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "protocol version mismatch"));
                            }
                            *shared.agent_info.lock().unwrap() = Some(AgentInfo { version, caps, arch, uid });
                            info!("agent connected (version {version})");
                            Ok(())
                        }
                        other => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("expected HelloResp, got {other:?}"))),
                    }
                })();
                if let Err(e) = ok {
                    warn!("agent handshake failed: {e}; retrying in {backoff:?}");
                    let _ = child.kill();
                    let _ = child.wait();
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
                *shared.writer.lock().unwrap() = Some(stdin);
                shared.connected.store(true, Ordering::SeqCst);
                backoff = Duration::from_secs(1);
                // Dispatch until EOF / error.
                loop {
                    match read_frame(&mut stdout) {
                        Ok(Some((stream, payload))) => {
                            let Ok(msg) = decode_server(&payload) else {
                                warn!("undecodable frame on stream {stream}");
                                continue;
                            };
                            dispatch(&shared, stream, msg);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            debug!("agent stream ended: {e}");
                            break;
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                warn!("agent connection lost; reconnecting in {backoff:?}");
                shared.clear_sessions();
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

fn dispatch(shared: &Shared, stream: u32, msg: ServerMsg) {
    match msg {
        ServerMsg::HelloResp { .. } => {
            // Stray duplicate; handshake already done.
        }
        ServerMsg::Pong => {
            if let Some(tx) = shared.control_pending.lock().unwrap().remove(&stream) {
                let _ = tx.send(ServerMsg::Pong);
            }
        }
        ServerMsg::FsResult(result) => {
            if let Some(tx) = shared.fs_pending.lock().unwrap().remove(&stream) {
                let _ = tx.send(result);
            }
        }
        ServerMsg::Started { pid } => {
            if let Some(tx) = shared.exec_sessions.lock().unwrap().get(&stream) {
                let _ = tx.send(ExecEvent::Started { pid });
            }
        }
        ServerMsg::Stdout(data) => {
            if let Some(tx) = shared.exec_sessions.lock().unwrap().get(&stream) {
                let _ = tx.send(ExecEvent::Stdout(data));
            }
        }
        ServerMsg::Stderr(data) => {
            if let Some(tx) = shared.exec_sessions.lock().unwrap().get(&stream) {
                let _ = tx.send(ExecEvent::Stderr(data));
            }
        }
        ServerMsg::Exit(status) => {
            if let Some(tx) = shared.exec_sessions.lock().unwrap().remove(&stream) {
                let _ = tx.send(ExecEvent::Exit(status));
            }
        }
        ServerMsg::TransferErr(e) => {
            if shared.exec_sessions.lock().unwrap().contains_key(&stream) {
                if let Some(tx) = shared.exec_sessions.lock().unwrap().remove(&stream) {
                    let _ = tx.send(ExecEvent::Error(e));
                }
            } else if let Some(tx) = shared.transfer_sessions.lock().unwrap().remove(&stream) {
                let _ = tx.send(ServerMsg::TransferErr(e));
            }
        }
        ServerMsg::PutStarted { .. } | ServerMsg::GetChunk { .. } => {
            if let Some(tx) = shared.transfer_sessions.lock().unwrap().get(&stream) {
                let _ = tx.send(msg);
            }
        }
        ServerMsg::GetEnd { .. } | ServerMsg::TransferOk | ServerMsg::HashResult(_) => {
            if let Some(tx) = shared.transfer_sessions.lock().unwrap().remove(&stream) {
                let _ = tx.send(msg);
            }
        }
        ServerMsg::WindowUpdate(_) | ServerMsg::Changed { .. } => {}
    }
}
