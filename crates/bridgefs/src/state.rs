//! Shared daemon state: inode table, open-handle table, exec registry.

use crate::agent::AgentConn;
use bridge_common::Config;
use bridge_proto::{FileKind, Ts};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64};

#[derive(Clone, Debug)]
pub struct InodeInfo {
    pub dev: u64,
    pub ino: u64,
    pub path: String,
    pub kind: FileKind,
    pub mode: u32,
    pub nlink: u32,
    pub refs: u64,
    pub excluded: bool,
}

pub struct InodeTable {
    pub next_ino: u64,
    pub by_ino: HashMap<u64, InodeInfo>,
    by_key: HashMap<(u64, u64), u64>,
}

impl InodeTable {
    pub fn new() -> Self {
        let mut t = InodeTable { next_ino: 2, by_ino: HashMap::new(), by_key: HashMap::new() };
        t.by_ino.insert(1, InodeInfo {
            dev: 0, ino: 0, path: "/".into(), kind: FileKind::Directory, mode: 0o040755,
            nlink: 2, refs: 1, excluded: false,
        });
        t
    }

    /// Return the existing FUSE inode for `(dev, ino)`, or allocate one.
    pub fn intern(&mut self, dev: u64, ino: u64, path: String, kind: FileKind, mode: u32, nlink: u32, excluded: bool) -> u64 {
        if let Some(fuse_ino) = self.by_key.get(&(dev, ino)) {
            if let Some(info) = self.by_ino.get_mut(fuse_ino) {
                info.path = path;
                info.kind = kind;
                info.mode = mode;
                info.nlink = nlink;
                info.refs += 1;
            }
            return *fuse_ino;
        }
        let fuse_ino = self.next_ino;
        self.next_ino += 1;
        self.by_key.insert((dev, ino), fuse_ino);
        self.by_ino.insert(fuse_ino, InodeInfo { dev, ino, path, kind, mode, nlink, refs: 1, excluded });
        fuse_ino
    }

    /// Allocate an inode for a synthetic entry (excluded dirs, `.bridge`).
    pub fn alloc_synthetic(&mut self, path: String, excluded: bool) -> u64 {
        // Reuse by path so repeated lookups return the same inode.
        if let Some(existing) = self.by_ino.iter().find(|(_, v)| v.path == path).map(|(k, _)| *k) {
            if let Some(info) = self.by_ino.get_mut(&existing) {
                info.refs += 1;
            }
            return existing;
        }
        let fuse_ino = self.next_ino;
        self.next_ino += 1;
        self.by_ino.insert(fuse_ino, InodeInfo {
            dev: 0, ino: 0, path, kind: FileKind::Directory, mode: 0o040755,
            nlink: 2, refs: 1, excluded,
        });
        fuse_ino
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HandleKind {
    Regular,
    Stub,
    Dir,
}

pub struct Handle {
    pub ino: u64,
    pub path: String,
    pub fh: u64,
    pub kind: HandleKind,
    pub write_buffer: Option<(u64, Vec<u8>)>,
    pub stub: Vec<u8>,
}

pub struct HandleTable {
    next: u64,
    pub files: HashMap<u64, Handle>,
}

impl HandleTable {
    pub fn new() -> Self {
        HandleTable { next: 1, files: HashMap::new() }
    }
    pub fn alloc(&mut self, h: Handle) -> u64 {
        let fh = self.next;
        self.next += 1;
        self.files.insert(fh, h);
        fh
    }
    pub fn get(&self, fh: &u64) -> Option<&Handle> {
        self.files.get(fh)
    }
    pub fn get_mut(&mut self, fh: &u64) -> Option<&mut Handle> {
        self.files.get_mut(fh)
    }
    pub fn remove(&mut self, fh: u64) -> Option<Handle> {
        self.files.remove(&fh)
    }
    pub fn len(&self) -> usize {
        self.files.len()
    }
}

#[derive(Clone, Debug)]
pub struct ExecRecord {
    pub run_id: String,
    pub pid: u32,
    pub command: String,
    pub started_at: Ts,
}

pub struct DaemonState {
    pub config: Config,
    pub agent: std::sync::Arc<AgentConn>,
    pub started_at: std::time::Instant,
    pub inodes: Mutex<InodeTable>,
    pub handles: Mutex<HandleTable>,
    pub execs: Mutex<HashMap<String, ExecRecord>>,
    pub stopping: AtomicBool,
    pub next_run_id: AtomicU64,
}

impl DaemonState {
    pub fn new(config: Config, agent: std::sync::Arc<AgentConn>) -> Self {
        DaemonState {
            config,
            agent,
            started_at: std::time::Instant::now(),
            inodes: Mutex::new(InodeTable::new()),
            handles: Mutex::new(HandleTable::new()),
            execs: Mutex::new(HashMap::new()),
            stopping: AtomicBool::new(false),
            next_run_id: AtomicU64::new(1),
        }
    }
    pub fn next_run_id(&self) -> String {
        let n = self.next_run_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        format!("run-{}", n)
    }
}
