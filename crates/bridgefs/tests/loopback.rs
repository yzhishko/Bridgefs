//! Loopback integration tests: the daemon's AgentConn talks to a real
//! `bridged` child process over stdio, rooted at a temporary folder.
//! No SSH and no /dev/fuse needed.

use bridge_common::{Config, Transport};
use bridge_proto::*;
use bridgefs::agent::{AgentConn, ExecEvent};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn bridged_bin() -> PathBuf {
    if let Ok(p) = std::env::var("BRIDGED_BIN") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/bridged")
}

fn setup(root: PathBuf) -> Arc<AgentConn> {
    std::fs::write(root.join("hello.txt"), b"hello bridgefs\n").unwrap();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/data.bin"), &[1u8, 2, 3, 4]).unwrap();
    let mut cfg = Config::default();
    cfg.name = "loopback".into();
    cfg.connection.host = "loopback".into();
    cfg.connection.transport = Transport::Stdio;
    cfg.connection.agent_path = bridged_bin().display().to_string();
    cfg.connection.remote_root = root.display().to_string();
    cfg.connection.io_timeout_ms = 10_000;
    AgentConn::start(&cfg)
}

fn fs(agent: &AgentConn, req: FsRequest) -> FsResponse {
    match agent.fs(req) {
        Ok(r) => r,
        Err(e) => panic!("fs request failed: errno {e}"),
    }
}

#[test]
fn filesystem_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let agent = setup(dir.path().to_path_buf());
    for _ in 0..50 {
        if agent.is_connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(agent.is_connected(), "agent should connect");

    let FsResponse::Entry(root) = fs(&agent, FsRequest::Lookup { path: "/".into() }) else { panic!("lookup /") };
    assert_eq!(root.kind, FileKind::Directory);

    let FsResponse::Entries(entries) = fs(&agent, FsRequest::Readdir { path: "/".into() }) else { panic!("readdir") };
    assert!(entries.iter().any(|e| e.name == "hello.txt"));

    let FsResponse::Opened { fh } = fs(&agent, FsRequest::Open { path: "/hello.txt".into(), flags: 0 }) else { panic!("open") };
    let FsResponse::Data(data) = fs(&agent, FsRequest::Read { path: "/hello.txt".into(), fh, offset: 0, size: 100 }) else { panic!("read") };
    assert_eq!(data, b"hello bridgefs\n");
    let FsResponse::Written(n) = fs(&agent, FsRequest::Write { path: "/hello.txt".into(), fh, offset: 0, data: b"HELLO".to_vec() }) else { panic!("write") };
    assert_eq!(n, 5);
    let _ = fs(&agent, FsRequest::Release { path: "/hello.txt".into(), fh });

    let FsResponse::Entry(e) = fs(&agent, FsRequest::Getattr { path: "/hello.txt".into() }) else { panic!("getattr") };
    assert_eq!(&e.size, &15);

    let _ = fs(&agent, FsRequest::Rename { from: "/hello.txt".into(), to: "/renamed.txt".into(), flags: 0 });
    assert!(matches!(fs(&agent, FsRequest::Lookup { path: "/renamed.txt".into() }), FsResponse::Entry(_)));
    assert!(agent.fs(FsRequest::Lookup { path: "/hello.txt".into() }).is_err());
}

fn run_exec(agent: &AgentConn, argv: &[&str], cwd: &str) -> (Vec<u8>, Vec<u8>, ExitStatus) {
    let mut session = agent
        .exec_start(ClientMsg::Exec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            cwd: cwd.into(),
            env: vec![],
            pty: None,
        })
        .expect("exec start");
    let mut out = Vec::new();
    let mut err = Vec::new();
    loop {
        match session.receiver.recv_timeout(Duration::from_secs(10)) {
            Ok(ExecEvent::Stdout(d)) => out.extend_from_slice(&d),
            Ok(ExecEvent::Stderr(d)) => err.extend_from_slice(&d),
            Ok(ExecEvent::Exit(s)) => return (out, err, s),
            Ok(ExecEvent::Started { .. }) => {}
            Ok(ExecEvent::Error(e)) => panic!("exec error errno {e}"),
            Err(e) => panic!("exec channel: {e}"),
        }
    }
}

#[test]
fn exec_pipes_and_exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    let agent = setup(dir.path().to_path_buf());
    for _ in 0..50 {
        if agent.is_connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let (out, _err, status) = run_exec(&agent, &["/bin/echo", "remote-hello"], "/");
    assert_eq!(out, b"remote-hello\n");
    assert_eq!(status, ExitStatus::Code(0));

    let (_o, err, status) = run_exec(&agent, &["/bin/sh", "-c", "echo out; echo err >&2; exit 7"], "/");
    assert!(err.windows(3).any(|w| w == b"err"));
    assert_eq!(status, ExitStatus::Code(7));
}

#[test]
fn exec_stdin_and_signal() {
    let dir = tempfile::tempdir().unwrap();
    let agent = setup(dir.path().to_path_buf());
    for _ in 0..50 {
        if agent.is_connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut session = agent
        .exec_start(ClientMsg::Exec {
            argv: vec!["/bin/cat".into()],
            cwd: "/".into(),
            env: vec![],
            pty: None,
        })
        .expect("cat");
    agent.exec_stdin(session.stream, b"ping\n").unwrap();
    agent.exec_stdin_eof(session.stream).unwrap();
    let mut out = Vec::new();
    loop {
        match session.receiver.recv_timeout(Duration::from_secs(10)) {
            Ok(ExecEvent::Stdout(d)) => out.extend_from_slice(&d),
            Ok(ExecEvent::Exit(s)) => {
                assert_eq!(s, ExitStatus::Code(0));
                break;
            }
            Ok(ExecEvent::Started { .. }) | Ok(ExecEvent::Stderr(_)) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(out, b"ping\n");
}

#[test]
fn transfer_put_get_and_copy_within() {
    let dir = tempfile::tempdir().unwrap();
    let agent = setup(dir.path().to_path_buf());
    for _ in 0..50 {
        if agent.is_connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let hash = blake3::hash(&data).to_hex().to_string();
    let (stream, existing, _) = agent.put_start("/upload.bin", data.len() as u64, 0o644, None, None).unwrap();
    assert_eq!(existing, 0);
    for (off, chunk) in data.chunks(65_536).enumerate() {
        agent.put_chunk(stream, (off * 65_536) as u64, chunk).unwrap();
    }
    agent.put_end_wait(stream, &hash).unwrap();
    assert_eq!(std::fs::read(dir.path().join("upload.bin")).unwrap(), data);

    // Get back and verify.
    let mut rx = agent.get("/upload.bin", 0).unwrap();
    let mut got = Vec::new();
    loop {
        match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
            ServerMsg::GetChunk { data, .. } => got.extend_from_slice(&data),
            ServerMsg::GetEnd { hash: h, .. } => {
                assert_eq!(h, hash);
                break;
            }
            other => panic!("unexpected get message {other:?}"),
        }
    }
    assert_eq!(got, data);

    agent.copy_within("/upload.bin", "/sub/copied.bin").unwrap();
    assert_eq!(std::fs::read(dir.path().join("sub/copied.bin")).unwrap(), data);
    assert_eq!(agent.hash_range("/upload.bin", 0, data.len() as u64).unwrap(), hash);
}

#[test]
fn exec_pty_merges_streams() {
    let dir = tempfile::tempdir().unwrap();
    let agent = setup(dir.path().to_path_buf());
    for _ in 0..50 {
        if agent.is_connected() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut session = agent
        .exec_start(ClientMsg::Exec {
            argv: vec!["/bin/sh".into(), "-c".into(), "echo pty-ok; tty".into()],
            cwd: "/".into(),
            env: vec![],
            pty: Some(WinSize { rows: 24, cols: 80, xpixel: 0, ypixel: 0 }),
        })
        .expect("pty exec");
    let mut out = Vec::new();
    loop {
        match session.receiver.recv_timeout(Duration::from_secs(10)) {
            Ok(ExecEvent::Stdout(d)) => out.extend_from_slice(&d),
            Ok(ExecEvent::Exit(s)) => {
                assert_eq!(s, ExitStatus::Code(0));
                break;
            }
            Ok(ExecEvent::Started { .. }) | Ok(ExecEvent::Stderr(_)) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("pty-ok"), "pty output missing: {text:?}");
    assert!(text.contains("/dev/pts/"), "expected a pty slave path: {text:?}");
}
