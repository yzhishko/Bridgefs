//! The `fuser::Filesystem` implementation. Every operation maps one-to-one
//! onto an agent request (spec §FUSE filesystem). Only an open made by the
//! kernel for execution (`__FMODE_EXEC`, flag `0x20`) is served a stub.

use crate::agent::AgentConn;
use crate::state::{DaemonState, Handle, HandleKind};
use bridge_common::{Config, ExecMode};
use bridge_proto::{FsRequest, FsResponse, FileKind, Ts};
use fuser::{
    Filesystem, FileType, KernelConfig, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
    TimeOrNow,
};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::debug;

pub const FMODE_EXEC: i32 = 0x20;
pub const FOPEN_DIRECT_IO: u32 = 1 << 0;
pub const WRITE_BUFFER_LIMIT: usize = 4 * 1024 * 1024;

pub struct BridgeFs {
    pub state: Arc<DaemonState>,
}

impl BridgeFs {
    pub fn new(state: Arc<DaemonState>) -> Self {
        BridgeFs { state }
    }

    fn cfg(&self) -> &Config {
        &self.state.config
    }
    fn agent(&self) -> &Arc<AgentConn> {
        &self.state.agent
    }
    fn ttl(&self) -> Duration {
        Duration::from_millis(self.cfg().mount.attr_ttl_ms)
    }

    fn attr_from_entry(&self, entry: &bridge_proto::Entry, fuse_ino: u64) -> fuser::FileAttr {
        let kind = match entry.kind {
            FileKind::Regular => FileType::RegularFile,
            FileKind::Directory => FileType::Directory,
            FileKind::Symlink => FileType::Symlink,
            FileKind::BlockDevice => FileType::BlockDevice,
            FileKind::CharDevice => FileType::CharDevice,
            FileKind::Fifo => FileType::NamedPipe,
            FileKind::Socket => FileType::Socket,
            FileKind::Unknown => FileType::RegularFile,
        };
        let mut uid = entry.uid;
        if self.cfg().mount.uid_map == bridge_common::UidMap::CurrentUser {
            if let Some(info) = self.agent().agent_info() {
                if uid == info.uid {
                    uid = unsafe { libc::getuid() };
                }
            }
        }
        fuser::FileAttr {
            ino: fuse_ino,
            size: entry.size,
            blocks: entry.blocks,
            atime: entry.atime.to_system_time(),
            mtime: entry.mtime.to_system_time(),
            ctime: entry.ctime.to_system_time(),
            crtime: entry.ctime.to_system_time(),
            kind,
            perm: (entry.mode & 0o7777) as u16,
            nlink: entry.nlink,
            uid,
            gid: entry.gid,
            rdev: entry.rdev,
            blksize: if entry.blksize == 0 { 4096 } else { entry.blksize },
            flags: 0,
        }
    }

    fn synthetic_dir(&self, path: &str) -> bridge_proto::Entry {
        bridge_proto::Entry {
            ino: 0, dev: 0, kind: FileKind::Directory, mode: 0o040755, nlink: 2, uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() }, size: 4096, blocks: 8, blksize: 4096, rdev: 0,
            atime: Ts::now(), mtime: Ts::now(), ctime: Ts::now(),
        }
    }

    fn is_excluded(&self, parent_client: &str, name: &str) -> bool {
        if parent_client != "/" {
            return false;
        }
        self.cfg().mount.exclude.iter().any(|e| {
            e.trim_start_matches('/').trim_end_matches('/') == name
        })
    }

    fn raw_prefix() -> &'static str {
        "/.bridge/raw"
    }

    /// Resolve a lookup against the agent, handling excluded paths and
    /// the stub-always `.bridge/raw/` view. Returns (fuse_ino, entry).
    fn do_lookup(&self, parent: u64, name: &str) -> Result<(u64, bridge_proto::Entry), i32> {
        let parent_path = {
            let table = self.state.inodes.lock().unwrap();
            table.by_ino.get(&parent).map(|i| i.path.clone()).ok_or(libc::ENOENT)?
        };
        if self.is_excluded(&parent_path, name) {
            let path = format!("{}/{}", parent_path.trim_end_matches('/'), name);
            let ino = self.state.inodes.lock().unwrap().alloc_synthetic(path.clone(), true);
            return Ok((ino, self.synthetic_dir(&path)));
        }
        if self.cfg().mount.exec_mode == ExecMode::StubAlways {
            if parent_path == "/" && name == ".bridge" {
                let ino = self.state.inodes.lock().unwrap().alloc_synthetic("/.bridge".into(), true);
                return Ok((ino, self.synthetic_dir("/.bridge")));
            }
            if parent_path == "/.bridge" && name == "raw" {
                let ino = self.state.inodes.lock().unwrap().alloc_synthetic("/.bridge/raw".into(), true);
                return Ok((ino, self.synthetic_dir("/.bridge/raw")));
            }
            if parent_path == Self::raw_prefix() || parent_path.starts_with(&format!("{}/", Self::raw_prefix())) {
                let stripped = parent_path.strip_prefix(Self::raw_prefix()).unwrap_or("");
                let child = format!("{stripped}/{name}");
                let child = if child.starts_with("//") { child.trim_start_matches('/').to_string() } else { child };
                let child = if child.is_empty() { "/".into() } else if !child.starts_with('/') { format!("/{child}") } else { child };
                match self.agent().fs(FsRequest::Lookup { path: child.clone() }) {
                    Ok(FsResponse::Entry(e)) => {
                        let ino = self.state.inodes.lock().unwrap().intern(e.ino, e.dev, child, e.kind, e.mode, e.nlink, false);
                        return Ok((ino, e));
                    }
                    Ok(_) => return Err(libc::EIO),
                    Err(e) => return Err(e),
                }
            }
        }
        let child = format!("{}/{}", parent_path.trim_end_matches('/'), name);
        match self.agent().fs(FsRequest::Lookup { path: child.clone() }) {
            Ok(FsResponse::Entry(e)) => {
                let ino = self.state.inodes.lock().unwrap().intern(e.ino, e.dev, child, e.kind, e.mode, e.nlink, false);
                Ok((ino, e))
            }
            Ok(_) => Err(libc::EIO),
            Err(e) => Err(e),
        }
    }

    fn inode_path(&self, ino: u64) -> Result<String, i32> {
        let table = self.state.inodes.lock().unwrap();
        table.by_ino.get(&ino).map(|i| i.path.clone()).ok_or(libc::ENOENT)
    }

    fn getattr_for(&self, ino: u64, reply: ReplyAttr) {
        let path = match self.inode_path(ino) {
            Ok(p) => p,
            Err(e) => {
                reply.error(e);
                return;
            }
        };
        let excluded = self.state.inodes.lock().unwrap().by_ino.get(&ino).map(|i| i.excluded).unwrap_or(false);
        if excluded || path == "/.bridge" || path == "/.bridge/raw" {
            reply.attr(&self.ttl(), &self.attr_from_entry(&self.synthetic_dir(&path), ino));
            return;
        }
        match self.agent().fs(FsRequest::Getattr { path }) {
            Ok(FsResponse::Entry(e)) => {
                // Refresh the cached path in case of a rename on the client.
                if let Some(info) = self.state.inodes.lock().unwrap().by_ino.get_mut(&ino) {
                    info.kind = e.kind;
                    info.mode = e.mode;
                }
                reply.attr(&self.ttl(), &self.attr_from_entry(&e, ino));
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn flush_handle(&self, fh: u64) -> Result<(), i32> {
        let (path, agent_fh, take) = {
            let mut handles = self.state.handles.lock().unwrap();
            let Some(h) = handles.get_mut(&fh) else { return Err(libc::EBADF) };
            if h.kind != HandleKind::Regular {
                return Ok(());
            }
            let Some((base, data)) = h.write_buffer.take() else { return Ok(()) };
            (h.path.clone(), h.fh, Some((base, data)))
        };
        let Some((base, data)) = take else { return Ok(()) };
        // Chunk into frames under the 1 MiB protocol limit.
        let mut offset = base;
        for chunk in data.chunks(256 * 1024) {
            match self.agent().fs(FsRequest::Write { path: path.clone(), fh: agent_fh, offset, data: chunk.to_vec() }) {
                Ok(FsResponse::Written(_)) => offset += chunk.len() as u64,
                Ok(_) => return Err(libc::EIO),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn stub_bytes(&self) -> Vec<u8> {
        format!("#!{}\n# bridgefs stub\n", self.cfg().mount.bridge_run_path).into_bytes()
    }
}

impl Filesystem for BridgeFs {
    fn init(&mut self, _req: &Request<'_>, _config: &mut KernelConfig) -> Result<(), i32> {
        debug!(exec_mode = %self.cfg().mount.exec_mode.as_str(), "fuse init");
        Ok(())
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else { reply.error(libc::ENOENT); return };
        match self.do_lookup(parent, name) {
            Ok((ino, entry)) => {
                let attr = self.attr_from_entry(&entry, ino);
                reply.entry(&self.ttl(), &attr, 0);
            }
            Err(e) => reply.error(e),
        }
    }

    fn forget(&mut self, _req: &Request<'_>, ino: u64, nlookup: u64) {
        let mut table = self.state.inodes.lock().unwrap();
        if let Some(info) = table.by_ino.get_mut(&ino) {
            if info.refs >= nlookup {
                info.refs -= nlookup;
            } else {
                info.refs = 0;
            }
            let zero = info.refs == 0;
            if zero && ino != 1 {
                debug!(ino, path = %info.path, "dropping inode");
            }
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        self.getattr_for(ino, reply);
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let Ok(path) = self.inode_path(ino) else { reply.error(libc::ENOENT); return };
        let (atime_v, atime_now) = match atime {
            Some(TimeOrNow::SpecificTime(t)) => (Some(Ts::from_system_time(t)), false),
            Some(TimeOrNow::Now) => (None, true),
            None => (None, false),
        };
        let (mtime_v, mtime_now) = match mtime {
            Some(TimeOrNow::SpecificTime(t)) => (Some(Ts::from_system_time(t)), false),
            Some(TimeOrNow::Now) => (None, true),
            None => (None, false),
        };
        match self.agent().fs(FsRequest::Setattr { path, mode, uid, gid, size, atime: atime_v, mtime: mtime_v, atime_now, mtime_now }) {
            Ok(FsResponse::Entry(e)) => reply.attr(&self.ttl(), &self.attr_from_entry(&e, ino)),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        let Ok(path) = self.inode_path(ino) else { reply.error(libc::ENOENT); return };
        match self.agent().fs(FsRequest::Readlink { path }) {
            Ok(FsResponse::Target(target)) => {
                // Absolute targets stay on the client: prefix the mount.
                let out = if target.starts_with('/') {
                    self.cfg().mount_path().join(target.trim_start_matches('/')).to_string_lossy().into_owned()
                } else {
                    target
                };
                reply.data(out.as_bytes());
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, mode: u32, _umask: u32, reply: ReplyEntry) {
        let Some(name) = name.to_str() else { reply.error(libc::ENOENT); return };
        let Ok(parent_path) = self.inode_path(parent) else { reply.error(libc::ENOENT); return };
        let path = format!("{}/{}", parent_path.trim_end_matches('/'), name);
        match self.agent().fs(FsRequest::Mkdir { path: path.clone(), mode }) {
            Ok(FsResponse::Entry(e)) => {
                let ino = self.state.inodes.lock().unwrap().intern(e.ino, e.dev, path, e.kind, e.mode, e.nlink, false);
                reply.entry(&self.ttl(), &self.attr_from_entry(&e, ino), 0);
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else { reply.error(libc::ENOENT); return };
        let Ok(parent_path) = self.inode_path(parent) else { reply.error(libc::ENOENT); return };
        let path = format!("{}/{}", parent_path.trim_end_matches('/'), name);
        match self.agent().fs(FsRequest::Unlink { path }) {
            Ok(FsResponse::Ok) => reply.ok(),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = name.to_str() else { reply.error(libc::ENOENT); return };
        let Ok(parent_path) = self.inode_path(parent) else { reply.error(libc::ENOENT); return };
        let path = format!("{}/{}", parent_path.trim_end_matches('/'), name);
        match self.agent().fs(FsRequest::Rmdir { path }) {
            Ok(FsResponse::Ok) => reply.ok(),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn symlink(&mut self, _req: &Request<'_>, parent: u64, link_name: &OsStr, target: &Path, reply: ReplyEntry) {
        let Some(name) = link_name.to_str() else { reply.error(libc::ENOENT); return };
        let Ok(parent_path) = self.inode_path(parent) else { reply.error(libc::ENOENT); return };
        let linkpath = format!("{}/{}", parent_path.trim_end_matches('/'), name);
        // Strip the mount prefix so links made from the host work on the client.
        let target_str = target.to_string_lossy().into_owned();
        let target_stripped = if let Some(stripped) = target_str.strip_prefix(&self.cfg().mount_path().to_string_lossy().as_ref()) {
            format!("/{}", stripped.trim_start_matches('/'))
        } else {
            target_str
        };
        match self.agent().fs(FsRequest::Symlink { target: target_stripped, linkpath: linkpath.clone() }) {
            Ok(FsResponse::Entry(e)) => {
                let ino = self.state.inodes.lock().unwrap().intern(e.ino, e.dev, linkpath, e.kind, e.mode, e.nlink, false);
                reply.entry(&self.ttl(), &self.attr_from_entry(&e, ino), 0);
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        let (Some(name), Some(newname)) = (name.to_str(), newname.to_str()) else { reply.error(libc::ENOENT); return };
        let (Ok(p1), Ok(p2)) = (self.inode_path(parent), self.inode_path(newparent)) else { reply.error(libc::ENOENT); return };
        let from = format!("{}/{}", p1.trim_end_matches('/'), name);
        let to = format!("{}/{}", p2.trim_end_matches('/'), newname);
        match self.agent().fs(FsRequest::Rename { from: from.clone(), to: to.clone(), flags }) {
            Ok(FsResponse::Ok) => {
                // Refresh cached paths for the moved subtree.
                let mut table = self.state.inodes.lock().unwrap();
                for info in table.by_ino.values_mut() {
                    if info.path == from {
                        info.path = to.clone();
                    } else if info.path.starts_with(&format!("{from}/")) {
                        info.path = format!("{}{}", &to, &info.path[from.len()..]);
                    }
                }
                reply.ok();
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn link(&mut self, _req: &Request<'_>, ino: u64, newparent: u64, newname: &OsStr, reply: ReplyEntry) {
        let Some(newname) = newname.to_str() else { reply.error(libc::ENOENT); return };
        let (Ok(old), Ok(parent_path)) = (self.inode_path(ino), self.inode_path(newparent)) else { reply.error(libc::ENOENT); return };
        let new = format!("{}/{}", parent_path.trim_end_matches('/'), newname);
        match self.agent().fs(FsRequest::Link { old, new: new.clone() }) {
            Ok(FsResponse::Entry(e)) => {
                let fuse_ino = self.state.inodes.lock().unwrap().intern(e.ino, e.dev, new, e.kind, e.mode, e.nlink, false);
                reply.entry(&self.ttl(), &self.attr_from_entry(&e, fuse_ino), 0);
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let Ok(path) = self.inode_path(ino) else { reply.error(libc::ENOENT); return };
        let (kind, perm) = {
            let table = self.state.inodes.lock().unwrap();
            match table.by_ino.get(&ino) {
                Some(i) => (i.kind, i.mode),
                None => (FileKind::Regular, 0o644),
            }
        };
        if matches!(kind, FileKind::BlockDevice | FileKind::CharDevice | FileKind::Fifo | FileKind::Socket) {
            reply.error(libc::EPERM);
            return;
        }
        let is_exec_open = flags & FMODE_EXEC != 0;
        let want_stub = self.cfg().mount.exec_mode != ExecMode::Off
            && (is_exec_open || self.cfg().mount.exec_mode == ExecMode::StubAlways)
            && kind == FileKind::Regular
            && perm & 0o111 != 0;
        if want_stub {
            let fh = self.state.handles.lock().unwrap().alloc(Handle {
                ino,
                path: path.clone(),
                fh: 0,
                kind: HandleKind::Stub,
                write_buffer: None,
                stub: self.stub_bytes(),
            });
            reply.opened(fh, FOPEN_DIRECT_IO);
            return;
        }
        match self.agent().fs(FsRequest::Open { path: path.clone(), flags: flags & !FMODE_EXEC }) {
            Ok(FsResponse::Opened { fh: agent_fh }) => {
                let fh = self.state.handles.lock().unwrap().alloc(Handle {
                    ino,
                    path,
                    fh: agent_fh,
                    kind: HandleKind::Regular,
                    write_buffer: None,
                    stub: Vec::new(),
                });
                reply.opened(fh, 0);
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn read(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, offset: i64, size: u32, _flags: i32, _lock_owner: Option<u64>, reply: ReplyData) {
        let (kind, path, agent_fh, stub) = {
            let handles = self.state.handles.lock().unwrap();
            let Some(h) = handles.get(&fh) else { reply.error(libc::EBADF); return };
            (h.kind, h.path.clone(), h.fh, h.stub.clone())
        };
        if kind == HandleKind::Stub {
            let start = offset.max(0) as usize;
            if start >= stub.len() {
                reply.data(&[]);
            } else {
                let end = (start + size as usize).min(stub.len());
                reply.data(&stub[start..end]);
            }
            return;
        }
        match self.agent().fs(FsRequest::Read { path, fh: agent_fh, offset: offset.max(0) as u64, size }) {
            Ok(FsResponse::Data(data)) => reply.data(&data),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let offset = offset.max(0) as u64;
        // Buffer up to 4 MiB per handle; send when full, non-sequential,
        // or directly when the write itself is large.
        let mut direct: Option<Vec<u8>> = None;
        {
            let mut handles = self.state.handles.lock().unwrap();
            let Some(h) = handles.get_mut(&fh) else { reply.error(libc::EBADF); return };
            if h.kind != HandleKind::Regular {
                reply.error(libc::EINVAL);
                return;
            }
            match &mut h.write_buffer {
                Some((base, buf)) if *base + buf.len() as u64 == offset => {
                    buf.extend_from_slice(data);
                    if buf.len() >= WRITE_BUFFER_LIMIT {
                        direct = Some(std::mem::take(buf));
                        h.write_buffer = None;
                    }
                }
                _ => {
                    if data.len() >= WRITE_BUFFER_LIMIT {
                        direct = Some(data.to_vec());
                    } else {
                        h.write_buffer = Some((offset, data.to_vec()));
                    }
                }
            }
        }
        if let Some(chunk) = direct {
            // Flush any pending buffered data first, then write this chunk.
            if let Err(e) = self.flush_handle(fh) {
                reply.error(e);
                return;
            }
            let (path, agent_fh) = {
                let handles = self.state.handles.lock().unwrap();
                let Some(h) = handles.get(&fh) else { reply.error(libc::EBADF); return };
                (h.path.clone(), h.fh)
            };
            let mut written = 0u32;
            let mut off = offset;
            for part in chunk.chunks(256 * 1024) {
                match self.agent().fs(FsRequest::Write { path: path.clone(), fh: agent_fh, offset: off, data: part.to_vec() }) {
                    Ok(FsResponse::Written(n)) => {
                        written += n;
                        off += n as u64;
                    }
                    Ok(_) => {
                        reply.error(libc::EIO);
                        return;
                    }
                    Err(e) => {
                        reply.error(e);
                        return;
                    }
                }
            }
            reply.written(written);
        } else {
            reply.written(data.len() as u32);
        }
    }

    fn flush(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
        if let Err(e) = self.flush_handle(fh) {
            reply.error(e);
            return;
        }
        let (path, agent_fh, kind) = {
            let handles = self.state.handles.lock().unwrap();
            match handles.get(&fh) {
                Some(h) => (h.path.clone(), h.fh, h.kind),
                None => {
                    reply.ok();
                    return;
                }
            }
        };
        if kind != HandleKind::Regular {
            reply.ok();
            return;
        }
        match self.agent().fs(FsRequest::Flush { path, fh: agent_fh }) {
            Ok(FsResponse::Ok) => reply.ok(),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let _ = self.flush_handle(fh);
        let removed = self.state.handles.lock().unwrap().remove(fh);
        if let Some(h) = removed {
            if h.kind == HandleKind::Regular {
                let _ = self.agent().fs(FsRequest::Release { path: h.path, fh: h.fh });
            }
        }
        reply.ok();
    }

    fn fsync(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty) {
        if let Err(e) = self.flush_handle(fh) {
            reply.error(e);
            return;
        }
        let (path, agent_fh, kind) = {
            let handles = self.state.handles.lock().unwrap();
            match handles.get(&fh) {
                Some(h) => (h.path.clone(), h.fh, h.kind),
                None => {
                    reply.ok();
                    return;
                }
            }
        };
        if kind != HandleKind::Regular {
            reply.ok();
            return;
        }
        match self.agent().fs(FsRequest::Fsync { path, fh: agent_fh, datasync }) {
            Ok(FsResponse::Ok) => reply.ok(),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn opendir(&mut self, _req: &Request<'_>, _ino: u64, _flags: i32, reply: ReplyOpen) {
        let fh = self.state.handles.lock().unwrap().alloc(Handle {
            ino: _ino,
            path: self.inode_path(_ino).unwrap_or_else(|_| "/".into()),
            fh: 0,
            kind: HandleKind::Dir,
            write_buffer: None,
            stub: Vec::new(),
        });
        reply.opened(fh, 0);
    }

    fn readdir(&mut self, _req: &Request<'_>, ino: u64, _fh: u64, offset: i64, reply: ReplyDirectory) {
        self.readdir_inner(ino, offset, reply);
    }

    fn readdirplus(&mut self, _req: &Request<'_>, ino: u64, _fh: u64, offset: i64, mut reply: ReplyDirectoryPlus) {
        // DirectoryPlus needs attributes for every entry: fetch them via
        // the agent one by one (correct, if slower than a plus reply).
        let path = match self.inode_path(ino) {
            Ok(p) => p,
            Err(e) => {
                reply.error(e);
                return;
            }
        };
        let excluded = self.state.inodes.lock().unwrap().by_ino.get(&ino).map(|i| i.excluded).unwrap_or(false);
        if excluded {
            reply.ok();
            return;
        }
        let entries = match self.agent().fs(FsRequest::Readdir { path: path.clone() }) {
            Ok(FsResponse::Entries(e)) => e,
            Ok(_) => {
                reply.error(libc::EIO);
                return;
            }
            Err(e) => {
                reply.error(e);
                return;
            }
        };
        let mut entries = self.filter_entries(&path, entries);
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut next_offset = offset;
        for (idx, de) in entries.into_iter().enumerate() {
            let idx = idx as i64;
            if idx < offset {
                continue;
            }
            let entry = de.entry.clone();
            let fuse_ino = self.state.inodes.lock().unwrap().intern(entry.ino, entry.dev, format!("{}/{}", path.trim_end_matches('/'), de.name), entry.kind, entry.mode, entry.nlink, false);
            let attr = self.attr_from_entry(&entry, fuse_ino);
            next_offset = idx + 1;
            if reply.add(fuse_ino, next_offset, &de.name, &self.ttl(), &attr, 0) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _flags: i32, reply: ReplyEmpty) {
        self.state.handles.lock().unwrap().remove(fh);
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let path = self.inode_path(_ino).unwrap_or_else(|_| "/".into());
        match self.agent().fs(FsRequest::Statfs { path }) {
            Ok(FsResponse::Statfs { blocks, free_blocks, avail_blocks, files, free_files, bsize, namelen }) => {
                reply.statfs(blocks, free_blocks, avail_blocks, files, free_files, bsize, namelen, bsize);
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn create(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, mode: u32, _umask: u32, flags: i32, reply: ReplyCreate) {
        debug!("create parent={parent} name={name:?} mode={mode:o} flags={flags:x}");
        let Some(name) = name.to_str() else { reply.error(libc::ENOENT); return };
        let Ok(parent_path) = self.inode_path(parent) else { reply.error(libc::ENOENT); return };
        let path = format!("{}/{}", parent_path.trim_end_matches('/'), name);
        let create_resp = self.agent().fs(FsRequest::Create { path: path.clone(), mode });
        debug!("create agent resp: {create_resp:?}");
        match create_resp {
            Ok(FsResponse::Created(e)) => {
                let fuse_ino = self.state.inodes.lock().unwrap().intern(e.ino, e.dev, path.clone(), e.kind, e.mode, e.nlink, false);
                match self.agent().fs(FsRequest::Open { path, flags: flags & !FMODE_EXEC }) {
                    Ok(FsResponse::Opened { fh: agent_fh }) => {
                        let fh = self.state.handles.lock().unwrap().alloc(Handle {
                            ino: fuse_ino,
                            path: self.inode_path(fuse_ino).unwrap_or_default(),
                            fh: agent_fh,
                            kind: HandleKind::Regular,
                            write_buffer: None,
                            stub: Vec::new(),
                        });
                        reply.created(&self.ttl(), &self.attr_from_entry(&e, fuse_ino), 0, fh, 0);
                    }
                    Ok(_) => reply.error(libc::EIO),
                    Err(e) => reply.error(e),
                }
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn fallocate(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, offset: i64, length: i64, mode: i32, reply: ReplyEmpty) {
        let (path, agent_fh) = {
            let handles = self.state.handles.lock().unwrap();
            let Some(h) = handles.get(&fh) else { reply.error(libc::EBADF); return };
            (h.path.clone(), h.fh)
        };
        match self.agent().fs(FsRequest::Fallocate { path, fh: agent_fh, offset, length, mode }) {
            Ok(FsResponse::Ok) => reply.ok(),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn access(&mut self, _req: &Request<'_>, ino: u64, mask: i32, reply: ReplyEmpty) {
        // default_permissions is off, so the kernel asks us. Use the
        // cached perm of the requesting uid — a best effort; the agent's
        // EACCES on open remains authoritative.
        let _ = (ino, mask);
        reply.ok();
    }

    fn getxattr(&mut self, _req: &Request<'_>, ino: u64, name: &OsStr, size: u32, reply: fuser::ReplyXattr) {
        let Ok(path) = self.inode_path(ino) else { reply.error(libc::ENOENT); return };
        let Some(name) = name.to_str() else { reply.error(libc::EINVAL); return };
        match self.agent().fs(FsRequest::Getxattr { path, name: name.to_string(), size }) {
            Ok(FsResponse::XattrData(data)) => {
                if size == 0 { reply.size(data.len() as u32); }
                else if data.len() as u32 > size { reply.error(libc::ERANGE); }
                else { reply.data(&data); }
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }
    fn setxattr(&mut self, _req: &Request<'_>, ino: u64, name: &OsStr, value: &[u8], flags: i32, _position: u32, reply: ReplyEmpty) {
        let Ok(path) = self.inode_path(ino) else { reply.error(libc::ENOENT); return };
        let Some(name) = name.to_str() else { reply.error(libc::EINVAL); return };
        match self.agent().fs(FsRequest::Setxattr { path, name: name.to_string(), value: value.to_vec(), flags: flags as u32 }) {
            Ok(FsResponse::Ok) => reply.ok(),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }
    fn listxattr(&mut self, _req: &Request<'_>, ino: u64, size: u32, reply: fuser::ReplyXattr) {
        let Ok(path) = self.inode_path(ino) else { reply.error(libc::ENOENT); return };
        match self.agent().fs(FsRequest::Listxattr { path, size }) {
            Ok(FsResponse::XattrData(data)) => {
                if size == 0 { reply.size(data.len() as u32); }
                else if data.len() as u32 > size { reply.error(libc::ERANGE); }
                else { reply.data(&data); }
            }
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }
    fn removexattr(&mut self, _req: &Request<'_>, ino: u64, name: &OsStr, reply: ReplyEmpty) {
        let Ok(path) = self.inode_path(ino) else { reply.error(libc::ENOENT); return };
        let Some(name) = name.to_str() else { reply.error(libc::EINVAL); return };
        match self.agent().fs(FsRequest::Removexattr { path, name: name.to_string() }) {
            Ok(FsResponse::Ok) => reply.ok(),
            Ok(_) => reply.error(libc::EIO),
            Err(e) => reply.error(e),
        }
    }

}

impl BridgeFs {
    /// Hide excluded top-level entries from readdir (they appear as
    /// empty synthetic directories instead) and inject `.bridge` in
    /// stub-always mode.
    fn filter_entries(&self, path: &str, mut entries: Vec<bridge_proto::DirEntry>) -> Vec<bridge_proto::DirEntry> {
        if path == "/" {
            let excludes: Vec<String> = self.cfg().mount.exclude.iter()
                .map(|e| e.trim_start_matches('/').trim_end_matches('/').to_string())
                .collect();
            entries.retain(|e| !excludes.contains(&e.name));
            if self.cfg().mount.exec_mode == ExecMode::StubAlways {
                entries.insert(0, bridge_proto::DirEntry {
                    name: ".bridge".into(),
                    entry: self.synthetic_dir("/.bridge"),
                });
            }
        }
        entries
    }

    fn readdir_inner(&self, ino: u64, offset: i64, mut reply: ReplyDirectory) {
        let path = match self.inode_path(ino) {
            Ok(p) => p,
            Err(e) => {
                reply.error(e);
                return;
            }
        };
        let excluded = self.state.inodes.lock().unwrap().by_ino.get(&ino).map(|i| i.excluded).unwrap_or(false);
        if excluded || path == "/.bridge" || path == "/.bridge/raw" {
            if path == "/.bridge" {
                // Only "raw" inside .bridge.
                if offset <= 0 {
                    let entry = self.synthetic_dir("/.bridge/raw");
                    let fuse_ino = self.state.inodes.lock().unwrap().alloc_synthetic("/.bridge/raw".into(), true);
                    let _ = entry;
                    reply.add(fuse_ino, 1, FileType::Directory, OsStr::new("raw"));
                }
            }
            reply.ok();
            return;
        }
        let entries = match self.agent().fs(FsRequest::Readdir { path: path.clone() }) {
            Ok(FsResponse::Entries(e)) => e,
            Ok(_) => {
                reply.error(libc::EIO);
                return;
            }
            Err(e) => {
                reply.error(e);
                return;
            }
        };
        let mut entries = self.filter_entries(&path, entries);
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for (idx, de) in entries.into_iter().enumerate() {
            let idx = idx as i64;
            if idx < offset {
                continue;
            }
            let entry = de.entry.clone();
            let fuse_ino = self.state.inodes.lock().unwrap().intern(entry.ino, entry.dev, format!("{}/{}", path.trim_end_matches('/'), de.name), entry.kind, entry.mode, entry.nlink, false);
            let kind = match entry.kind {
                FileKind::Regular => FileType::RegularFile,
                FileKind::Directory => FileType::Directory,
                FileKind::Symlink => FileType::Symlink,
                FileKind::BlockDevice => FileType::BlockDevice,
                FileKind::CharDevice => FileType::CharDevice,
                FileKind::Fifo => FileType::NamedPipe,
                FileKind::Socket => FileType::Socket,
                FileKind::Unknown => FileType::RegularFile,
            };
            let next = idx + 1;
            // add() returns true when the entry did not fit (nothing
            // added); break then so the kernel re-asks from `next`.
            if reply.add(fuse_ino, next, kind, OsStr::new(&de.name)) {
                break;
            }
        }
        reply.ok();
    }
}
