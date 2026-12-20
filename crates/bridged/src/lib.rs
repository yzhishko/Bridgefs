//! Client-side agent. Speaks the `bridge-proto` framing on stdin/stdout
//! (logs go to stderr), serves filesystem calls from a local root, spawns
//! processes with pipes or a PTY, and performs streamed transfers.
//!
//! `serve_stdio(root)` is the whole agent; the binary is a thin wrapper.

use bridge_proto::*;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use std::io::Write;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, warn};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CAPS: &[&str] = &[CAP_PTY, CAP_COPY_WITHIN, CAP_TRANSFER];

fn errno_of(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// Map a client path (`/etc/hosts`) onto the local `root` tree.
fn resolve(root: &Path, client_path: &str) -> PathBuf {
    let stripped = client_path.strip_prefix('/').unwrap_or(client_path);
    if stripped.is_empty() {
        root.to_path_buf()
    } else if root == Path::new("/") {
        PathBuf::from(client_path)
    } else {
        root.join(stripped)
    }
}

fn entry_from_meta(path: &Path, meta: &Metadata) -> Entry {
    let ts = |t: SystemTime| {
        Ts::from_system_time(t)
    };
    Entry {
        ino: meta.ino(),
        dev: meta.dev(),
        kind: FileKind::from_mode(meta.mode()),
        mode: meta.mode(),
        nlink: meta.nlink() as u32,
        uid: meta.uid(),
        gid: meta.gid(),
        size: meta.len(),
        blocks: meta.blocks(),
        blksize: meta.blksize() as u32,
        rdev: meta.rdev() as u32,
        atime: ts(meta.accessed().unwrap_or(SystemTime::UNIX_EPOCH)),
        mtime: ts(meta.modified().unwrap_or(SystemTime::UNIX_EPOCH)),
        ctime: ts(meta.created().unwrap_or(SystemTime::UNIX_EPOCH)),
    }
}

fn lookup_entry(root: &Path, client_path: &str) -> Result<Entry, i32> {
    let local = resolve(root, client_path);
    std::fs::symlink_metadata(&local).map(|m| entry_from_meta(&local, &m)).map_err(|e| errno_of(&e))
}

fn set_times(path: &Path, atime: Option<Ts>, mtime: Option<Ts>, atime_now: bool, mtime_now: bool) -> Result<(), i32> {
    let now = Ts::now();
    let conv = |t: Ts| libc::timespec { tv_sec: t.sec, tv_nsec: t.nsec as libc::time_t };
    let mut ts = [conv(atime.unwrap_or(now)), conv(mtime.unwrap_or(now))];
    if atime_now {
        ts[0] = conv(now);
    }
    if mtime_now {
        ts[1] = conv(now);
    }
    // Only call utimensat when at least one time was requested.
    if atime.is_some() || mtime.is_some() || atime_now || mtime_now {
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), ts.as_mut_ptr(), 0) };
        if rc != 0 {
            return Err(errno_of(&std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn fs_handle(req: FsRequest, root: &Path, handles: &std::sync::Mutex<Handles>) -> Result<FsResponse, i32> {
    match req {
        FsRequest::Lookup { path } => Ok(FsResponse::Entry(lookup_entry(root, &path)?)),
        FsRequest::Getattr { path } => Ok(FsResponse::Entry(lookup_entry(root, &path)?)),
        FsRequest::Setattr { path, mode, uid, gid, size, atime, mtime, atime_now, mtime_now } => {
            let local = resolve(root, &path);
            if let Some(mode) = mode {
                std::fs::set_permissions(&local, std::fs::Permissions::from_mode(mode)).map_err(|e| errno_of(&e))?;
            }
            if uid.is_some() || gid.is_some() {
                let (u, g) = match (&uid, &gid) {
                    (Some(u), Some(g)) => (*u as libc::uid_t, *g as libc::gid_t),
                    (Some(u), None) => (*u as libc::uid_t, (-1i32) as libc::gid_t),
                    (None, Some(g)) => ((-1i32) as libc::uid_t, *g as libc::gid_t),
                    _ => unreachable!(),
                };
                let cpath = std::ffi::CString::new(local.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
                if unsafe { libc::chown(cpath.as_ptr(), u, g) } != 0 {
                    return Err(errno_of(&std::io::Error::last_os_error()));
                }
            }
            if let Some(size) = size {
                let f = File::options().write(true).open(&local).map_err(|e| errno_of(&e))?;
                f.set_len(size).map_err(|e| errno_of(&e))?;
            }
            set_times(&local, atime, mtime, atime_now, mtime_now)?;
            Ok(FsResponse::Entry(lookup_entry(root, &path)?))
        }
        FsRequest::Readdir { path } => {
            let local = resolve(root, &path);
            let mut entries = Vec::new();
            for ent in std::fs::read_dir(&local).map_err(|e| errno_of(&e))? {
                let ent = ent.map_err(|e| errno_of(&e))?;
                let meta = std::fs::symlink_metadata(ent.path()).map_err(|e| errno_of(&e))?;
                entries.push(DirEntry { name: ent.file_name().to_string_lossy().into_owned(), entry: entry_from_meta(&ent.path(), &meta) });
            }
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(FsResponse::Entries(entries))
        }
        FsRequest::Open { path, flags } => {
            let local = resolve(root, &path);
            // Validate by opening once; the handle table records the file.
            let mut opts = File::options();
            if flags & libc::O_RDWR != 0 {
                opts.read(true).write(true);
            } else if flags & libc::O_WRONLY != 0 {
                opts.write(true);
            } else {
                opts.read(true);
            }
            if flags & libc::O_CREAT != 0 {
                opts.create(true);
            }
            if flags & libc::O_TRUNC != 0 {
                opts.truncate(true);
            }
            if flags & libc::O_EXCL != 0 {
                opts.create_new(true);
            }
            if flags & libc::O_APPEND != 0 {
                opts.append(true);
            }
            opts.open(&local).map_err(|e| errno_of(&e))?;
            let mut guard = handles.lock().unwrap();
            let fh = guard.next_fh;
            guard.next_fh += 1;
            guard.files.insert(fh, OpenFile { path: local, flags });
            Ok(FsResponse::Opened { fh })
        }
        FsRequest::Read { path, fh, offset, size } => {
            let local = {
                let g = handles.lock().unwrap();
                g.files.get(&fh).map(|f| f.path.clone()).ok_or(libc::EBADF)?
            };
            let _ = path;
            let mut f = File::open(&local).map_err(|e| errno_of(&e))?;
            let mut buf = vec![0u8; size as usize];
            let n = f.read_at(&mut buf, offset).map_err(|e| errno_of(&e))?;
            buf.truncate(n);
            Ok(FsResponse::Data(buf))
        }
        FsRequest::Write { path, fh, offset, data } => {
            let (local, flags) = {
                let g = handles.lock().unwrap();
                match g.files.get(&fh) {
                    Some(f) => (f.path.clone(), f.flags),
                    None => return Err(libc::EBADF),
                }
            };
            let _ = path;
            let mut opts = File::options();
            if flags & libc::O_APPEND != 0 {
                opts.append(true);
            } else {
                opts.write(true);
            }
            let mut f = opts.open(&local).map_err(|e| errno_of(&e))?;
            let n = if flags & libc::O_APPEND != 0 {
                f.write_all(&data).map_err(|e| errno_of(&e))?;
                data.len() as u32
            } else {
                f.write_at(&data, offset).map_err(|e| errno_of(&e))? as u32
            };
            Ok(FsResponse::Written(n))
        }
        FsRequest::Create { path, mode } => {
            let local = resolve(root, &path);
            tracing::debug!("agent create path={local:?} mode={mode:o}");
            let mut opts = File::options();
            opts.write(true).create_new(true).mode(mode & 0o7777);
            opts.open(&local).map_err(|e| errno_of(&e))?;
            Ok(FsResponse::Created(lookup_entry(root, &path)?))
        }
        FsRequest::Flush { fh, .. } => {
            let g = handles.lock().unwrap();
            if !g.files.contains_key(&fh) {
                return Err(libc::EBADF);
            }
            Ok(FsResponse::Ok)
        }
        FsRequest::Fsync { fh, datasync, .. } => {
            let local = {
                let g = handles.lock().unwrap();
                g.files.get(&fh).map(|f| f.path.clone()).ok_or(libc::EBADF)?
            };
            let f = File::open(&local).map_err(|e| errno_of(&e))?;
            if datasync {
                f.sync_data().map_err(|e| errno_of(&e))?;
            } else {
                f.sync_all().map_err(|e| errno_of(&e))?;
            }
            Ok(FsResponse::Ok)
        }
        FsRequest::Release { fh, .. } => {
            handles.lock().unwrap().files.remove(&fh);
            Ok(FsResponse::Ok)
        }
        FsRequest::Unlink { path } => {
            std::fs::remove_file(resolve(root, &path)).map_err(|e| errno_of(&e))?;
            Ok(FsResponse::Ok)
        }
        FsRequest::Rename { from, to, flags } => {
            if flags & 0x2 != 0 && std::fs::symlink_metadata(resolve(root, &to)).is_ok() {
                return Err(libc::EEXIST);
            }
            std::fs::rename(resolve(root, &from), resolve(root, &to)).map_err(|e| errno_of(&e))?;
            Ok(FsResponse::Ok)
        }
        FsRequest::Mkdir { path, mode } => {
            std::fs::create_dir(resolve(root, &path)).map_err(|e| errno_of(&e))?;
            let local = resolve(root, &path);
            let _ = std::fs::set_permissions(&local, std::fs::Permissions::from_mode(mode & 0o7777));
            Ok(FsResponse::Entry(lookup_entry(root, &path)?))
        }
        FsRequest::Rmdir { path } => {
            std::fs::remove_dir(resolve(root, &path)).map_err(|e| errno_of(&e))?;
            Ok(FsResponse::Ok)
        }
        FsRequest::Symlink { target, linkpath } => {
            std::os::unix::fs::symlink(&target, resolve(root, &linkpath)).map_err(|e| errno_of(&e))?;
            Ok(FsResponse::Entry(lookup_entry(root, &linkpath)?))
        }
        FsRequest::Readlink { path } => {
            let local = resolve(root, &path);
            let target = std::fs::read_link(&local).map_err(|e| errno_of(&e))?;
            Ok(FsResponse::Target(target.to_string_lossy().into_owned()))
        }
        FsRequest::Link { old, new } => {
            std::fs::hard_link(resolve(root, &old), resolve(root, &new)).map_err(|e| errno_of(&e))?;
            Ok(FsResponse::Entry(lookup_entry(root, &new)?))
        }
        FsRequest::Statfs { path } => {
            let local = resolve(root, &path);
            let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
            let cpath = std::ffi::CString::new(local.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
            if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } != 0 {
                return Err(errno_of(&std::io::Error::last_os_error()));
            }
            Ok(FsResponse::Statfs {
                blocks: st.f_blocks as u64,
                free_blocks: st.f_bfree as u64,
                avail_blocks: st.f_bavail as u64,
                files: st.f_files as u64,
                free_files: st.f_ffree as u64,
                bsize: st.f_bsize as u32,
                namelen: st.f_namemax as u32,
            })
        }
        FsRequest::Fallocate { path, fh, offset, length, mode } => {
            let local = {
                let g = handles.lock().unwrap();
                match g.files.get(&fh) {
                    Some(f) => f.path.clone(),
                    None => return Err(libc::EBADF),
                }
            };
            let _ = path;
            let f = File::options().write(true).open(&local).map_err(|e| errno_of(&e))?;
            let rc = unsafe { libc::fallocate(f.as_raw_fd(), mode, offset, length) };
            if rc != 0 {
                return Err(errno_of(&std::io::Error::last_os_error()));
            }
            Ok(FsResponse::Ok)
        }
        // Xattrs: always fetch the full value; the daemon applies the
        // kernel's size/ERANGE rules.
        FsRequest::Getxattr { path, name, .. } => {
            let local = resolve(root, &path);
            let cpath = std::ffi::CString::new(local.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
            let cname = std::ffi::CString::new(name.as_bytes()).map_err(|_| libc::EINVAL)?;
            let n = unsafe { libc::lgetxattr(cpath.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0) };
            if n < 0 {
                return Err(errno_of(&std::io::Error::last_os_error()));
            }
            let mut buf = vec![0u8; n as usize];
            let rc = unsafe { libc::lgetxattr(cpath.as_ptr(), cname.as_ptr(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if rc < 0 {
                return Err(errno_of(&std::io::Error::last_os_error()));
            }
            buf.truncate(rc as usize);
            Ok(FsResponse::XattrData(buf))
        }
        FsRequest::Setxattr { path, name, value, flags } => {
            let local = resolve(root, &path);
            let cpath = std::ffi::CString::new(local.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
            let cname = std::ffi::CString::new(name.as_bytes()).map_err(|_| libc::EINVAL)?;
            let rc = unsafe { libc::lsetxattr(cpath.as_ptr(), cname.as_ptr(), value.as_ptr() as *const libc::c_void, value.len(), flags as i32) };
            if rc != 0 {
                return Err(errno_of(&std::io::Error::last_os_error()));
            }
            Ok(FsResponse::Ok)
        }
        FsRequest::Listxattr { path, .. } => {
            let local = resolve(root, &path);
            let cpath = std::ffi::CString::new(local.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
            let n = unsafe { libc::llistxattr(cpath.as_ptr(), std::ptr::null_mut(), 0) };
            if n < 0 {
                return Err(errno_of(&std::io::Error::last_os_error()));
            }
            let mut buf = vec![0u8; n as usize];
            let rc = unsafe { libc::llistxattr(cpath.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
            if rc < 0 {
                return Err(errno_of(&std::io::Error::last_os_error()));
            }
            buf.truncate(rc as usize);
            Ok(FsResponse::XattrData(buf))
        }
        FsRequest::Removexattr { path, name } => {
            let local = resolve(root, &path);
            let cpath = std::ffi::CString::new(local.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
            let cname = std::ffi::CString::new(name.as_bytes()).map_err(|_| libc::EINVAL)?;
            let rc = unsafe { libc::lremovexattr(cpath.as_ptr(), cname.as_ptr()) };
            if rc != 0 {
                return Err(errno_of(&std::io::Error::last_os_error()));
            }
            Ok(FsResponse::Ok)
        }
    }
}

struct OpenFile {
    path: PathBuf,
    #[allow(dead_code)]
    flags: i32,
}
struct Handles {
    files: HashMap<u64, OpenFile>,
    next_fh: u64,
}
impl Handles {
    fn new() -> Self {
        Handles { files: HashMap::new(), next_fh: 1 }
    }
}

struct PutSession {
    dest: PathBuf,
    part: PathBuf,
    size: u64,
    mode: u32,
    mtime: Option<Ts>,
}

fn hash_file_range(path: &Path, offset: u64, len: Option<u64>) -> Result<String, i32> {
    let f = File::open(path).map_err(|e| errno_of(&e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut pos = offset;
    loop {
        let want = match len {
            Some(l) if pos >= offset + l => break,
            Some(l) => ((offset + l - pos).min(buf.len() as u64)) as usize,
            None => buf.len(),
        };
        let n = f.read_at(&mut buf[..want], pos).map_err(|e| errno_of(&e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        pos += n as u64;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn signal_group(pid: u32, sig: i32) {
    // Children are process-group leaders (process_group(0) / setsid).
    unsafe {
        libc::kill(-(pid as i32), sig);
    }
}

/// Shared frame writer; every send is one locked write so frames from
/// concurrent exec/transfer tasks never interleave.
type Writer = Arc<Mutex<tokio::io::Stdout>>;

async fn send(writer: &Writer, stream: u32, msg: &ServerMsg) {
    let payload = match postcard::to_allocvec(msg) {
        Ok(p) => p,
        Err(e) => {
            warn!("encode error: {e}");
            return;
        }
    };
    if payload.len() > MAX_FRAME {
        warn!("dropping oversized frame ({} bytes)", payload.len());
        return;
    }
    let mut w = writer.lock().await;
    let _ = w.write_all(&(payload.len() as u32).to_be_bytes()).await;
    let _ = w.write_all(&stream.to_be_bytes()).await;
    let _ = w.write_all(&payload).await;
    let _ = w.flush().await;
}

#[derive(Debug)]
enum ExecControl {
    Stdin(Vec<u8>),
    StdinEof,
    Signal(i32),
    Resize(WinSize),
    WindowUpdate(u32),
}

struct Credit {
    sent: AtomicUsize,
    acked: AtomicUsize,
}
impl Credit {
    async fn wait_room(&self) {
        while self.sent.load(Ordering::SeqCst).saturating_sub(self.acked.load(Ordering::SeqCst)) >= EXEC_WINDOW {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

async fn pump_reader(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    writer: Writer,
    stream: u32,
    is_stderr: bool,
    credit: Arc<Credit>,
) {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                credit.wait_room().await;
                let msg = if is_stderr {
                    ServerMsg::Stderr(buf[..n].to_vec())
                } else {
                    ServerMsg::Stdout(buf[..n].to_vec())
                };
                credit.sent.fetch_add(n, Ordering::SeqCst);
                send(&writer, stream, &msg).await;
            }
        }
    }
}

/// HOME/USER/LOGNAME/SHELL from the agent's passwd entry, plus a default
/// PATH when the forwarded environment lacks one.
fn login_defaults() -> Vec<(String, String)> {
    let mut out = Vec::new();
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() {
            let cstr = |p: *const libc::c_char| -> Option<String> {
                if p.is_null() { return None; }
                std::ffi::CStr::from_ptr(p).to_str().ok().map(str::to_string)
            };
            if let Some(home) = cstr((*pw).pw_dir) {
                out.push(("HOME".into(), home));
            }
            if let Some(name) = cstr((*pw).pw_name) {
                out.push(("USER".into(), name.clone()));
                out.push(("LOGNAME".into(), name));
            }
            if let Some(shell) = cstr((*pw).pw_shell) {
                out.push(("SHELL".into(), shell));
            }
        }
    }
    let home = out.iter().find(|(k, _)| k == "HOME").map(|(_, v)| v.clone());
    let path = match home {
        Some(h) => format!("{h}/.local/bin:/usr/local/bin:/usr/bin:/bin"),
        None => "/usr/local/bin:/usr/bin:/bin".to_string(),
    };
    out.push(("PATH".into(), path));
    out
}

fn set_winsize(fd: RawFd, ws: WinSize) {
    let winsize = libc::winsize { ws_row: ws.rows, ws_col: ws.cols, ws_xpixel: ws.xpixel, ws_ypixel: ws.ypixel };
    unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &winsize); }
}

async fn run_exec(
    stream: u32,
    writer: Writer,
    req: ClientMsg,
    root: PathBuf,
    mut ctrl_rx: mpsc::UnboundedReceiver<ExecControl>,
) {
    let ClientMsg::Exec { argv, cwd, env, pty } = req else { return };
    if argv.is_empty() {
        send(&writer, stream, &ServerMsg::TransferErr(libc::ENOENT)).await;
        return;
    }
    let credit = Arc::new(Credit { sent: AtomicUsize::new(0), acked: AtomicUsize::new(0) });
    let local_cwd = resolve(&root, &cwd);
    // In loopback mode (remote_root != "/") an absolute client path is
    // looked up under the root when it exists there (scripts placed in
    // the fake root); system binaries fall through to the real path.
    // On a real client remote_root == "/" and argv[0] is already real.
    let program = if root != Path::new("/") && Path::new(&argv[0]).is_absolute() {
        let mapped = resolve(&root, &argv[0]);
        if mapped.exists() {
            mapped
        } else {
            PathBuf::from(&argv[0])
        }
    } else {
        PathBuf::from(&argv[0])
    };
    tracing::debug!("agent exec program={program:?} argv={argv:?} cwd={local_cwd:?} pty={}", pty.is_some());
    let mut cmd = Command::new(&program);
    cmd.args(&argv[1..]).env_clear();
    for (k, v) in &env {
        cmd.env(k, v);
    }
    // Login-environment defaults the host must not supply (see
    // bridge_route::filter_env): HOME/USER/LOGNAME/SHELL from passwd,
    // plus a sane PATH. Only fill what was not explicitly forwarded.
    for (k, v) in login_defaults() {
        if !env.iter().any(|(ek, _)| ek == &k) {
            cmd.env(k, v);
        }
    }
    cmd.current_dir(&local_cwd);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let (mut child, mut master_file): (Child, Option<tokio::fs::File>) = if let Some(ws) = pty {
        // PTY: openpty, spawn with slave as all stdio, setsid + TIOCSCTTY.
        let pair = match nix::pty::openpty(None, None) {
            Ok(pair) => pair,
            Err(e) => {
                warn!("openpty failed: {e}");
                send(&writer, stream, &ServerMsg::TransferErr(libc::EIO)).await;
                return;
            }
        };
        let (master, slave) = (pair.master, pair.slave);
        set_winsize(master.as_raw_fd(), ws);
        // Raw mode on the slave: stdin relayed from a host pipe must not
        // be line-buffered or echoed back as output (that made
        // `ls | grep x` print every line). Interactive programs set
        // their own termios when they start.
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut termios) } == 0 {
            unsafe { libc::cfmakeraw(&mut termios) };
            let _ = unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &termios) };
        }
        let slave_fd = slave.as_raw_fd();
        // Placeholder stdio; pre_exec dup2's the slave onto 0/1/2 in the
        // child. (Passing raw fds via Stdio::from_raw_fd leaks the parent
        // copies in tokio's spawn, which kept the PTY slave open and
        // delayed master EOF by the full reader-join timeout.)
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        let slave_owned: OwnedFd = slave.into();
        unsafe {
            cmd.pre_exec(move || {
                for target in [0, 1, 2] {
                    if libc::dup2(slave_fd, target) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Become session leader with the slave as controlling tty.
                let r = libc::ioctl(slave_fd, libc::TIOCSCTTY, 0);
                if r < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                warn!("spawn failed: {e}");
                send(&writer, stream, &ServerMsg::TransferErr(errno_of(&e))).await;
                return;
            }
        };
        drop(slave_owned);
        (child, Some(unsafe { tokio::fs::File::from_raw_fd(master.into_raw_fd()) }))
    } else {
        cmd.process_group(0);
        match cmd.spawn() {
            Ok(c) => (c, None),
            Err(e) => {
                warn!("spawn failed: {e}");
                send(&writer, stream, &ServerMsg::TransferErr(errno_of(&e))).await;
                return;
            }
        }
    };
    let pid = child.id().unwrap_or(0);
    send(&writer, stream, &ServerMsg::Started { pid }).await;

    let mut readers = Vec::new();
    let mut child_stdin = child.stdin.take();
    if let Some(master) = &mut master_file {
        // Single merged channel for PTY output; the control loop below
        // writes stdin to the master itself.
        match master.try_clone().await {
            Ok(reader) => readers.push(tokio::spawn(pump_reader(
                reader, writer.clone(), stream, false, credit.clone(),
            ))),
            Err(e) => warn!("pty try_clone failed: {e}"),
        }
        let _ = child_stdin.take();
    } else {
        if let Some(stdout) = child.stdout.take() {
            readers.push(tokio::spawn(pump_reader(stdout, writer.clone(), stream, false, credit.clone())));
        }
        if let Some(stderr) = child.stderr.take() {
            readers.push(tokio::spawn(pump_reader(stderr, writer.clone(), stream, true, credit.clone())));
        }
    }

    let mut stdin_open = true;
    let status = loop {
        tokio::select! {
            biased;
            status = child.wait() => break status,
            msg = ctrl_rx.recv() => {
                match msg {
                    None => {
                        // Daemon went away: hang up the process group.
                        signal_group(pid, libc::SIGHUP);
                        break child.wait().await;
                    }
                    Some(ExecControl::Stdin(data)) => {
                        if let Some(master) = &mut master_file {
                            let _ = master.write_all(&data).await;
                        } else if let Some(stdin) = &mut child_stdin {
                            let _ = stdin.write_all(&data).await;
                        }
                    }
                    Some(ExecControl::StdinEof) => {
                        if master_file.is_some() {
                            let _ = master_file.as_mut().unwrap().write_all(b"\x04").await;
                        } else if stdin_open {
                            drop(child_stdin.take());
                            stdin_open = false;
                        }
                    }
                    Some(ExecControl::Signal(n)) => signal_group(pid, n),
                    Some(ExecControl::Resize(ws)) => {
                        if let Some(master) = &master_file {
                            set_winsize(master.as_raw_fd(), ws);
                        }
                    }
                    Some(ExecControl::WindowUpdate(n)) => {
                        credit.acked.fetch_add(n as usize, Ordering::SeqCst);
                    }
                }
            }
        }
    };
    drop(child_stdin);
    drop(master_file);
    for r in readers {
        let _ = tokio::time::timeout(Duration::from_millis(500), r).await;
    }
    let exit = match status {
        Ok(s) if s.success() => ExitStatus::Code(s.code().unwrap_or(0)),
        Ok(s) => match s.code() {
            Some(c) => ExitStatus::Code(c),
            None => ExitStatus::Signal(std::os::unix::process::ExitStatusExt::signal(&s).unwrap_or(libc::SIGTERM)),
        },
        Err(_) => ExitStatus::Code(255),
    };
    send(&writer, stream, &ServerMsg::Exit(exit)).await;
}

/// Serve the protocol on stdin/stdout until EOF. `root` is the client
/// folder shown at the mount root.
pub async fn serve_stdio(root: PathBuf) -> std::io::Result<()> {
    let writer: Writer = Arc::new(Mutex::new(tokio::io::stdout()));
    let handles = Arc::new(std::sync::Mutex::new(Handles::new()));
    let exec_ctrl: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<ExecControl>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let puts: Arc<std::sync::Mutex<HashMap<u32, PutSession>>> = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mut stdin = tokio::io::stdin();

    loop {
        let mut hdr = [0u8; 8];
        if stdin.read_exact(&mut hdr).await.is_err() {
            debug!("connection closed (stdin EOF)");
            break;
        }
        let len = u32::from_be_bytes(hdr[..4].try_into().unwrap()) as usize;
        let stream = u32::from_be_bytes(hdr[4..].try_into().unwrap());
        if len > MAX_FRAME {
            warn!("oversized frame {len}; closing");
            break;
        }
        let mut payload = vec![0u8; len];
        if stdin.read_exact(&mut payload).await.is_err() {
            break;
        }
        let msg = match decode_client(&payload) {
            Ok(m) => m,
            Err(e) => {
                warn!("decode error: {e}");
                continue;
            }
        };
        match msg {
            ClientMsg::Hello { version, caps: _ } => {
                if version / 10 != PROTOCOL_VERSION / 10 {
                    warn!("protocol version mismatch: client {version}, agent {PROTOCOL_VERSION}");
                }
                send(&writer, stream, &ServerMsg::HelloResp {
                    version: PROTOCOL_VERSION,
                    caps: CAPS.iter().map(|s| s.to_string()).collect(),
                    arch: std::env::consts::ARCH.to_string(),
                    os: std::env::consts::OS.to_string(),
                    uid: unsafe { libc::getuid() },
                }).await;
            }
            ClientMsg::Ping => {
                send(&writer, stream, &ServerMsg::Pong).await;
            }
            ClientMsg::Fs(req) => {
                tracing::debug!("agent fs request on stream {stream}: {req:?}");
                let root = root.clone();
                let handles = handles.clone();
                let resp = tokio::task::spawn_blocking(move || fs_handle(req, &root, &handles))
                    .await
                    .unwrap_or(Err(libc::EIO));
                send(&writer, stream, &ServerMsg::FsResult(resp)).await;
            }
            ClientMsg::Exec { .. } => {
                let (tx, rx) = mpsc::unbounded_channel();
                exec_ctrl.lock().await.insert(stream, tx);
                let writer = writer.clone();
                let root = root.clone();
                tokio::spawn(async move {
                    run_exec(stream, writer, msg, root, rx).await;
                    // Registry cleanup happens via the sender being dropped
                    // when this task ends; the dispatch loop overwrites on
                    // reuse of the stream id.
                });
            }
            ClientMsg::Stdin(data) => {
                if let Some(tx) = exec_ctrl.lock().await.get(&stream) {
                    let _ = tx.send(ExecControl::Stdin(data));
                }
            }
            ClientMsg::StdinEof => {
                if let Some(tx) = exec_ctrl.lock().await.get(&stream) {
                    let _ = tx.send(ExecControl::StdinEof);
                }
            }
            ClientMsg::Signal(n) => {
                if let Some(tx) = exec_ctrl.lock().await.get(&stream) {
                    let _ = tx.send(ExecControl::Signal(n));
                }
            }
            ClientMsg::Resize(ws) => {
                if let Some(tx) = exec_ctrl.lock().await.get(&stream) {
                    let _ = tx.send(ExecControl::Resize(ws));
                }
            }
            ClientMsg::WindowUpdate(n) => {
                if let Some(tx) = exec_ctrl.lock().await.get(&stream) {
                    let _ = tx.send(ExecControl::WindowUpdate(n));
                }
            }
            ClientMsg::PutStart { path, size, mode, mtime, resume_offset } => {
                let root = root.clone();
                let puts = puts.clone();
                let resp = tokio::task::spawn_blocking(move || -> Result<ServerMsg, i32> {
                    let dest = resolve(&root, &path);
                    let mut part = dest.clone().into_os_string();
                    part.push(".bridge-part");
                    let part = PathBuf::from(part);
                    let (existing_size, existing_hash) = if part.exists() {
                        let sz = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
                        let hash = hash_file_range(&part, 0, None).ok();
                        (sz, hash)
                    } else {
                        (0, None)
                    };
                    if let Some(n) = resume_offset {
                        if n > existing_size {
                            return Err(libc::EINVAL);
                        }
                        let f = File::options().write(true).open(&part).map_err(|e| errno_of(&e))?;
                        f.set_len(n).map_err(|e| errno_of(&e))?;
                    } else if !part.exists() {
                        if let Some(parent) = dest.parent() {
                            std::fs::create_dir_all(parent).map_err(|e| errno_of(&e))?;
                        }
                        File::create(&part).map_err(|e| errno_of(&e))?;
                    }
                    puts.lock().unwrap().insert(stream, PutSession { dest, part, size, mode, mtime });
                    Ok(ServerMsg::PutStarted { existing_size, existing_hash })
                })
                .await
                .unwrap_or(Err(libc::EIO));
                match resp {
                    Ok(m) => send(&writer, stream, &m).await,
                    Err(e) => send(&writer, stream, &ServerMsg::TransferErr(e)).await,
                }
            }
            ClientMsg::PutChunk { offset, data } => {
                let puts = puts.clone();
                let resp = tokio::task::spawn_blocking(move || -> Result<(), i32> {
                    let guard = puts.lock().unwrap();
                    let session = guard.get(&stream).ok_or(libc::EBADF)?;
                    let f = File::options().write(true).open(&session.part).map_err(|e| errno_of(&e))?;
                    f.write_at(&data, offset).map_err(|e| errno_of(&e))?;
                    Ok(())
                })
                .await
                .unwrap_or(Err(libc::EIO));
                if let Err(e) = resp {
                    send(&writer, stream, &ServerMsg::TransferErr(e)).await;
                }
            }
            ClientMsg::PutEnd { hash } => {
                let puts = puts.clone();
                let resp = tokio::task::spawn_blocking(move || -> Result<(), i32> {
                    let session = puts.lock().unwrap().remove(&stream).ok_or(libc::EBADF)?;
                    let actual = hash_file_range(&session.part, 0, None)?;
                    if actual != hash {
                        let _ = std::fs::remove_file(&session.part);
                        return Err(libc::EIO);
                    }
                    std::fs::rename(&session.part, &session.dest).map_err(|e| errno_of(&e))?;
                    let _ = std::fs::set_permissions(&session.dest, std::fs::Permissions::from_mode(session.mode & 0o7777));
                    if let Some(mtime) = session.mtime {
                        let _ = set_times(&session.dest, None, Some(mtime), false, false);
                    }
                    Ok(())
                })
                .await
                .unwrap_or(Err(libc::EIO));
                match resp {
                    Ok(()) => send(&writer, stream, &ServerMsg::TransferOk).await,
                    Err(e) => send(&writer, stream, &ServerMsg::TransferErr(e)).await,
                }
            }
            ClientMsg::Get { path, offset } => {
                let root = root.clone();
                let writer = writer.clone();
                tokio::spawn(async move {
                    let local = resolve(&root, &path);
                    let resp = tokio::task::spawn_blocking(move || -> Result<(File, u64, u32, Option<Ts>), i32> {
                        let f = File::open(&local).map_err(|e| errno_of(&e))?;
                        let m = f.metadata().map_err(|e| errno_of(&e))?;
                        use std::os::unix::fs::MetadataExt;
                        let mode = m.mode();
                        let mtime = m.modified().ok().map(Ts::from_system_time);
                        Ok((f, m.len(), mode, mtime))
                    })
                    .await
                    .unwrap_or_else(|_| Err(libc::EIO));
                    let (file, size, mode, mtime) = match resp {
                        Ok(v) => v,
                        Err(e) => {
                            send(&writer, stream, &ServerMsg::TransferErr(e)).await;
                            return;
                        }
                    };
                    let mut hasher = blake3::Hasher::new();
                    let mut buf = vec![0u8; TRANSFER_CHUNK];
                    let mut pos = offset;
                    let mut err: Option<i32> = None;
                    while pos < size {
                        let want = ((size - pos).min(buf.len() as u64)) as usize;
                        match file.read_at(&mut buf[..want], pos) {
                            Ok(0) => break,
                            Ok(n) => {
                                hasher.update(&buf[..n]);
                                send(&writer, stream, &ServerMsg::GetChunk { offset: pos, data: buf[..n].to_vec() }).await;
                                pos += n as u64;
                            }
                            Err(e) => {
                                err = Some(errno_of(&e));
                                break;
                            }
                        }
                    }
                    match err {
                        Some(e) => send(&writer, stream, &ServerMsg::TransferErr(e)).await,
                        None => send(&writer, stream, &ServerMsg::GetEnd { hash: hasher.finalize().to_hex().to_string(), mode, mtime }).await,
                    }
                });
            }
            ClientMsg::CopyWithin { from, to } => {
                let root = root.clone();
                let resp = tokio::task::spawn_blocking(move || -> Result<(), i32> {
                    let src = resolve(&root, &from);
                    let dst = resolve(&root, &to);
                    if src == dst {
                        return Ok(());
                    }
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent).map_err(|e| errno_of(&e))?;
                    }
                    let meta = std::fs::symlink_metadata(&src).map_err(|e| errno_of(&e))?;
                    if meta.is_dir() {
                        return Err(libc::EISDIR);
                    }
                    std::fs::copy(&src, &dst).map_err(|e| errno_of(&e))?;
                    let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(meta.mode() & 0o7777));
                    let _ = set_times(&dst, None, Some(Ts::from_system_time(meta.modified().unwrap_or(SystemTime::UNIX_EPOCH))), false, false);
                    Ok(())
                })
                .await
                .unwrap_or(Err(libc::EIO));
                match resp {
                    Ok(()) => send(&writer, stream, &ServerMsg::TransferOk).await,
                    Err(e) => send(&writer, stream, &ServerMsg::TransferErr(e)).await,
                }
            }
            ClientMsg::HashRange { path, offset, len } => {
                let root = root.clone();
                let resp = tokio::task::spawn_blocking(move || {
                    hash_file_range(&resolve(&root, &path), offset, Some(len))
                })
                .await
                .unwrap_or(Err(libc::EIO));
                match resp {
                    Ok(h) => send(&writer, stream, &ServerMsg::HashResult(h)).await,
                    Err(e) => send(&writer, stream, &ServerMsg::TransferErr(e)).await,
                }
            }
        }
    }
    // Connection dropped: hang up every process group we started.
    // (Exec tasks see their control channel close and SIGHUP themselves;
    // this is a belt-and-braces sweep via the registry being dropped.)
    debug!("agent exiting");
    Ok(())
}

#[allow(dead_code)]
fn _unused(_: &OsStr) {}

pub fn parse_args(args: &[String]) -> Result<(bool, PathBuf), String> {
    let mut stdio = false;
    let mut root = PathBuf::from("/");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stdio" => stdio = true,
            "--root" => {
                i += 1;
                root = PathBuf::from(args.get(i).ok_or("--root needs a value")?);
            }
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    Ok((stdio, root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_under_root() {
        assert_eq!(resolve(Path::new("/tmp/r"), "/etc/hosts"), PathBuf::from("/tmp/r/etc/hosts"));
        assert_eq!(resolve(Path::new("/tmp/r"), "/"), PathBuf::from("/tmp/r"));
        assert_eq!(resolve(Path::new("/"), "/etc/hosts"), PathBuf::from("/etc/hosts"));
    }

    #[test]
    fn parse_args_ok() {
        assert_eq!(parse_args(&["--stdio".into()]).unwrap(), (true, PathBuf::from("/")));
        assert_eq!(parse_args(&["--stdio".into(), "--root".into(), "/tmp/x".into()]).unwrap(), (true, PathBuf::from("/tmp/x")));
        assert!(parse_args(&["--bogus".into()]).is_err());
    }
}
