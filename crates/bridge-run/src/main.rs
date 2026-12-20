//! `bridge-run` — the shebang interpreter named by every FUSE stub.
//!
//! The kernel runs it as `bridge-run <mount path> <args...>`. It asks the
//! daemon for a routing decision, then either relays I/O for a remote
//! run, `execvp`s a host binary, performs a streamed transfer, or
//! prompts / denies. Exit codes mirror the remote process (128+N for a
//! signal death, 255 for a lost connection).

use bridge_common::control::{ControlMsg, connect, recv_msg, send_msg};
use bridge_common::transfer::{copy_within, dir_list, get_file, put_file, remote_exec_status};
use bridge_common::{Config, home_dir};
use bridge_proto::{ExitStatus, WinSize};
use bridge_route::{
    Decision, Side, filter_env, is_path_like, to_client, translate_args,
};
use std::io::{BufRead, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};

fn err_exit(msg: &str, code: i32) -> ! {
    eprintln!("bridge: {msg}");
    exit(code);
}

fn is_tty(fd: i32) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

fn term_size(fd: i32) -> WinSize {
    let mut ws = libc::winsize { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 };
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if rc != 0 {
        WinSize { rows: 24, cols: 80, xpixel: 0, ypixel: 0 }
    } else {
        WinSize { rows: ws.ws_row, cols: ws.ws_col, xpixel: ws.ws_xpixel, ypixel: ws.ws_ypixel }
    }
}

struct TermiosGuard {
    fd: i32,
    orig: libc::termios,
    active: bool,
}

impl TermiosGuard {
    fn make_raw(fd: i32) -> Option<Self> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return None;
        }
        let mut raw = orig;
        unsafe {
            libc::cfmakeraw(&mut raw);
            // Keep output post-processing on the host tty: the remote
            // slave is raw, so relayed `\n` arrives bare and must still
            // become `\r\n` here, or line-oriented output stair-steps.
            raw.c_oflag |= libc::OPOST | libc::ONLCR;
        }
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return None;
        }
        Some(TermiosGuard { fd, orig, active: true })
    }
}
impl Drop for TermiosGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }
}

fn find_config(exe_mount_path: &str) -> Option<Config> {
    if let Ok(name) = std::env::var("BRIDGEFS_NAME") {
        return Config::load(&name).ok();
    }
    bridge_common::find_containing(Path::new(exe_mount_path))
}

fn search_host(command: &str, paths: &str) -> Option<PathBuf> {
    for dir in std::env::split_paths(Path::new(paths)) {
        let candidate = dir.join(command);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            use std::os::unix::fs::PermissionsExt;
            if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                return Some(candidate);
            }
        }
    }
    None
}

fn run_local(command: &str, args: &[String], exe_mount_path: &str) -> ! {
    // BRIDGE_ORIG_PATH is the host PATH saved by shell-init; fall back
    // to PATH minus any entry inside a mount.
    let mounts: Vec<PathBuf> = bridge_common::load_all()
        .iter()
        .map(|c| c.mount_path())
        .collect();
    let raw = std::env::var("BRIDGE_ORIG_PATH").unwrap_or_else(|_| std::env::var("PATH").unwrap_or_default());
    let filtered: Vec<PathBuf> = std::env::split_paths(Path::new(&raw))
        .filter(|p| !mounts.iter().any(|m| p.starts_with(m)))
        .collect();
    let host_path = if Path::new(exe_mount_path).parent().is_some() && !Path::new(exe_mount_path).starts_with(&home_dir())
        && std::path::absolute(exe_mount_path).map(|a| a.is_file()).unwrap_or(false)
        && !mounts.iter().any(|m| Path::new(exe_mount_path).starts_with(m))
    {
        Some(PathBuf::from(exe_mount_path))
    } else {
        search_host(command, &filtered.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(":"))
    };
    let Some(host_path) = host_path else {
        eprintln!("bridge: {command} not found on host");
        exit(127);
    };
    let mut cmd = Command::new(&host_path);
    cmd.args(args);
    let err = cmd.exec();
    eprintln!("bridge: failed to exec {}: {err}", host_path.display());
    exit(127);
}

fn do_remote(cfg: &Config, argv_client: Vec<String>, cwd_client: String, pty: Option<WinSize>) -> ! {
    let mut stream = match connect(&cfg.name) {
        Ok(s) => s,
        Err(e) => err_exit(&format!("cannot connect to daemon: {e}"), 255),
    };
    let env: Vec<(String, String)> = std::env::vars().map(|(k, v)| (k, v)).collect();
    let env = filter_env(&env, &cfg.env.forward);
    if send_msg(&mut stream, &ControlMsg::ExecStart(bridge_common::control::ExecStart {
        argv: argv_client,
        cwd: cwd_client.clone(),
        env,
        pty,
    })).is_err() {
        err_exit(&format!("connection to {} lost", cfg.connection.host), 255);
    }
    let use_pty = pty.is_some();
    let _raw = if use_pty && is_tty(0) { TermiosGuard::make_raw(0) } else { None };
    // stdin -> daemon
    let stdin_thread = {
        let mut s = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => err_exit("cannot dup control socket", 255),
        };
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            let mut buf = [0u8; 8192];
            loop {
                match lock.read(&mut buf) {
                    Ok(0) => {
                        let _ = send_msg(&mut s, &ControlMsg::ExecStdinEof);
                        return;
                    }
                    Ok(n) => {
                        if send_msg(&mut s, &ControlMsg::ExecStdin(buf[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        })
    };
    // signals -> daemon
    let signal_thread = {
        let mut s = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => err_exit("cannot dup control socket", 255),
        };
        std::thread::spawn(move || {
            let signals = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];
            let mut iterator = match signal_hook::iterator::Signals::new(&signals) {
                Ok(it) => it,
                Err(_) => return,
            };
            for sig in iterator.forever() {
                if send_msg(&mut s, &ControlMsg::ExecSignal(sig)).is_err() {
                    return;
                }
            }
        })
    };
    // SIGWINCH -> Resize
    let _winch_thread = if use_pty {
        let mut s = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => err_exit("cannot dup control socket", 255),
        };
        Some(std::thread::spawn(move || {
            if let Ok(mut iterator) = signal_hook::iterator::Signals::new(&[libc::SIGWINCH]) {
                for _ in iterator.forever() {
                    let ws = term_size(1);
                    if send_msg(&mut s, &ControlMsg::ExecResize(ws)).is_err() {
                        return;
                    }
                }
            }
        }))
    } else {
        None
    };
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    loop {
        match recv_msg(&mut stream) {
            Ok(ControlMsg::ExecStdout(data)) => {
                let _ = stdout.write_all(&data);
                let _ = stdout.flush();
            }
            Ok(ControlMsg::ExecStderr(data)) => {
                let _ = stderr.write_all(&data);
                let _ = stderr.flush();
            }
            Ok(ControlMsg::ExecStarted { .. }) => {}
            Ok(ControlMsg::ExecExit(status)) => {
                // Do not join the stdin/signal threads (they block on
                // input forever); exit() tears them down.
                let _ = (&stdin_thread, &signal_thread);
                drop(_raw);
                exit(match status {
                    ExitStatus::Code(c) => c,
                    ExitStatus::Signal(n) => 128 + n,
                });
            }
            Ok(ControlMsg::Error { message }) => {
                eprintln!("bridge: {message}");
                drop(_raw);
                exit(255);
            }
            Ok(_) => {}
            Err(_) => {
                eprintln!("bridge: connection to {} lost", cfg.connection.host);
                drop(_raw);
                exit(255);
            }
        }
    }
}

fn ask_remote(cfg: &Config, exe_mount_path: &str, args: &[String], cwd: &Path) -> bool {
    let Ok(mut tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") else {
        return false; // No TTY: treat as Deny (spec §bridge-run).
    };
    let _ = write!(tty, "bridge: run {} on {}? [y/N] ", Path::new(exe_mount_path).file_name().and_then(|n| n.to_str()).unwrap_or(""), cfg.connection.host);
    let _ = tty.flush();
    let mut line = String::new();
    let _ = std::io::BufReader::new(tty).read_line(&mut line);
    line.trim().eq_ignore_ascii_case("y") || line.trim().eq_ignore_ascii_case("yes")
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 {
        eprintln!("usage: bridge-run <mount-path> [args...]");
        exit(2);
    }
    // The kernel passes argv[1] as typed (possibly relative); resolve
    // it against the cwd so mount discovery and translation work.
    let exe_mount_path_owned: String = {
        let p = Path::new(&argv[1]);
        if p.is_absolute() {
            argv[1].clone()
        } else {
            std::env::current_dir().map(|c| c.join(p).display().to_string()).unwrap_or_else(|_| argv[1].clone())
        }
    };
    let exe_mount_path = exe_mount_path_owned.as_str();
    let args: Vec<String> = argv[2..].to_vec();
    // Loop guard: never run bridge-run itself through the mount.
    if Path::new(exe_mount_path).file_name().and_then(|n| n.to_str()) == Some("bridge-run") {
        eprintln!("bridge: refusing to run bridge-run through the mount");
        exit(126);
    }
    let Some(cfg) = find_config(exe_mount_path) else {
        eprintln!("bridge: {exe_mount_path} is not under a bridgefs mount");
        exit(127);
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let command = Path::new(exe_mount_path).file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let forced = match std::env::var("BRIDGE_ROUTE").as_deref() {
        Ok("remote") => Some(Side::Client),
        Ok("local") => Some(Side::Host),
        _ => None,
    };
    let mut stream = match connect(&cfg.name) {
        Ok(s) => s,
        Err(e) => err_exit(&format!("cannot connect to daemon: {e}"), 255),
    };
    let env: Vec<(String, String)> = std::env::vars().map(|(k, v)| (k, v)).collect();
    if send_msg(&mut stream, &ControlMsg::Route(bridge_common::control::RouteRequest {
        exe_mount_path: exe_mount_path.to_string(),
        args: args.clone(),
        cwd: cwd.display().to_string(),
        tty: is_tty(0) && is_tty(1),
        forced,
        env,
    })).is_err() {
        err_exit(&format!("connection to {} lost", cfg.connection.host), 255);
    }
    let response = match recv_msg(&mut stream) {
        Ok(ControlMsg::RouteResponse(r)) => r,
        Ok(ControlMsg::Error { message }) => err_exit(&message, 255),
        Ok(_) => err_exit("unexpected daemon reply", 255),
        Err(_) => err_exit(&format!("connection to {} lost", cfg.connection.host), 255),
    };
    for w in &response.warnings {
        eprintln!("bridge: {w}");
    }
    match response.decision {
        Decision::Remote => {
            let mount = cfg.mount_path();
            let exe_client = to_client(Path::new(exe_mount_path), &mount).to_string_lossy().into_owned();
            let mut argv_client = vec![exe_client];
            argv_client.extend(response.translated_args.iter().map(|t| t.text.clone()));
            let pty = if is_tty(0) && is_tty(1) { Some(term_size(1)) } else { None }; // PTY only when both stdin and stdout are terminals; piped stdin needs pipes-mode EOF.
            do_remote(&cfg, argv_client, response.cwd_client.unwrap_or_else(|| cfg.client_home()), pty);
        }
        Decision::Local => run_local(&command, &args, exe_mount_path),
        Decision::Transfer => {
            if !transfer_command(&cfg, &command, &args, &cwd) {
                // Unsupported shape: fall back to the real command
                // through the mount (spec §File transfer).
                run_local(&command, &args, exe_mount_path);
            }
            exit(0);
        }
        Decision::Ask => {
            if ask_remote(&cfg, exe_mount_path, &args, &cwd) {
                // Re-route forced remote.
                let mut s = match connect(&cfg.name) {
                    Ok(s) => s,
                    Err(e) => err_exit(&format!("cannot connect to daemon: {e}"), 255),
                };
                let env: Vec<(String, String)> = std::env::vars().map(|(k, v)| (k, v)).collect();
                if send_msg(&mut s, &ControlMsg::Route(bridge_common::control::RouteRequest {
                    exe_mount_path: exe_mount_path.to_string(),
                    args: args.clone(),
                    cwd: cwd.display().to_string(),
                    tty: is_tty(0) && is_tty(1),
                    forced: Some(Side::Client),
                    env,
                })).is_err() {
                    err_exit(&format!("connection to {} lost", cfg.connection.host), 255);
                }
                if let Ok(ControlMsg::RouteResponse(r)) = recv_msg(&mut s) {
                    let mount = cfg.mount_path();
                    let exe_client = to_client(Path::new(exe_mount_path), &mount).to_string_lossy().into_owned();
                    let mut argv_client = vec![exe_client];
                    argv_client.extend(r.translated_args.iter().map(|t| t.text.clone()));
                    let pty = if is_tty(0) && is_tty(1) { Some(term_size(1)) } else { None }; // PTY only when both stdin and stdout are terminals; piped stdin needs pipes-mode EOF.
                    do_remote(&cfg, argv_client, r.cwd_client.unwrap_or_else(|| cfg.client_home()), pty);
                }
            }
            eprintln!("bridge: denied (ask declined)");
            exit(126);
        }
        Decision::Deny => {
            if let Some(rule) = &response.matched_rule {
                eprintln!("bridge: denied by rule {rule}");
            } else {
                eprintln!("bridge: denied");
            }
            exit(126);
        }
    }
}

// ---- Transfer (cp/mv) -------------------------------------------------

struct CopyOpts {
    recursive: bool,
    archive: bool,
    preserve: bool,
    force: bool,
    no_clobber: bool,
    verbose: bool,
    target_dir: Option<String>,
}

/// Parse the supported cp/mv flag subset. `None` = unsupported flag,
/// which makes the caller fall back to running the real command.
fn parse_copy_args(args: &[String]) -> Option<(CopyOpts, Vec<String>)> {
    let mut opts = CopyOpts {
        recursive: false, archive: false, preserve: false, force: false,
        no_clobber: false, verbose: false, target_dir: None,
    };
    let mut positionals = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            positionals.extend_from_slice(&args[i + 1..]);
            break;
        } else if let Some(v) = arg.strip_prefix("--target-directory=") {
            opts.target_dir = Some(v.to_string());
        } else if arg.starts_with("--") {
            match arg.as_str() {
                "--recursive" | "--dereference" => opts.recursive = true,
                "--archive" => {
                    opts.archive = true;
                    opts.recursive = true;
                    opts.preserve = true;
                }
                "--preserve" => opts.preserve = true,
                "--force" => opts.force = true,
                "--no-clobber" => opts.no_clobber = true,
                "--verbose" => opts.verbose = true,
                _ => return None,
            }
        } else if arg.starts_with('-') && arg.len() > 1 {
            let mut chars = arg[1..].chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    'r' | 'R' => opts.recursive = true,
                    'a' => {
                        opts.archive = true;
                        opts.recursive = true;
                        opts.preserve = true;
                    }
                    'p' => opts.preserve = true,
                    'f' => opts.force = true,
                    'n' => opts.no_clobber = true,
                    'v' => opts.verbose = true,
                    't' => {
                        let rest: String = chars.collect();
                        opts.target_dir = Some(if rest.is_empty() {
                            i += 1;
                            args.get(i)?.clone()
                        } else {
                            rest
                        });
                        break;
                    }
                    _ => return None,
                }
            }
        } else {
            positionals.push(arg.clone());
        }
        i += 1;
    }
    if opts.target_dir.is_some() && positionals.len() != 1 {
        return None;
    }
    if opts.target_dir.is_none() && positionals.len() < 2 {
        return None;
    }
    Some((opts, positionals))
}

fn side_of(path_str: &str, cwd: &Path, cfg: &Config) -> Option<Side> {
    let mount = cfg.mount_path();
    let home = home_dir();
    if is_path_like(path_str) || Path::new(&cwd.join(path_str)).exists() {
        bridge_route::classify_arg_with_exists(path_str, cwd, &mount, &home, &|p| p.exists())
    } else {
        None
    }
}

fn transfer_command(cfg: &Config, command: &str, args: &[String], cwd: &Path) -> bool {
    if !matches!(command, "cp" | "mv") {
        return false;
    }
    let (mut opts, positionals) = match parse_copy_args(args) {
        Some(v) => v,
        None => return false,
    };
    // `mv` moves whole directory trees without `-r`; `cp` needs it.
    if command == "mv" {
        opts.recursive = true;
    }
    let (srcs, dest): (Vec<String>, String) = if let Some(td) = &opts.target_dir {
        (positionals.clone(), td.clone())
    } else {
        let (d, rest) = positionals.split_last().unwrap();
        (rest.to_vec(), d.clone())
    };
    let mount = cfg.mount_path();
    let dest_side = side_of(&dest, cwd, cfg);
    let mut any_mixed = false;
    for src in &srcs {
        if let (Some(s), Some(d)) = (side_of(src, cwd, cfg), dest_side) {
            if s != d {
                any_mixed = true;
            }
        }
    }
    if !any_mixed {
        return false; // Single-machine copy: real command is right.
    }
    let is_mv = command == "mv";
    for src in &srcs {
        if !transfer_one(cfg, src, &dest, &opts, cwd, &mount) {
            eprintln!("bridge: transfer of {src} failed");
            exit(1);
        }
        if is_mv {
            // Delete the source only after a verified copy.
            let src_side = side_of(src, cwd, cfg);
            match src_side {
                Some(Side::Host) => {
                    let p = if Path::new(src).is_absolute() { PathBuf::from(src) } else { cwd.join(src) };
                    let _ = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
                }
                Some(Side::Client) => {
                    let client_src = if Path::new(src).is_absolute() {
                        to_client(Path::new(src), &mount).to_string_lossy().into_owned()
                    } else {
                        // Relative client paths resolve against the cwd.
                        let resolved = cwd.join(src);
                        to_client(&resolved, &mount).to_string_lossy().into_owned()
                    };
                    let _ = remote_exec_status(cfg, &["/bin/rm".into(), "-rf".into(), client_src], "/");
                }
                None => {}
            }
        }
    }
    true
}

fn dest_for(src: &str, dest: &str, cwd: &Path, cfg: &Config) -> String {
    let mount = cfg.mount_path();
    let dest_path = if Path::new(dest).is_absolute() {
        PathBuf::from(dest)
    } else {
        cwd.join(dest)
    };
    // If dest is an existing directory, copy into it under the src name.
    let is_dir = if dest_side_is_client(dest, cwd, cfg) {
        dir_list(cfg, &to_client(&dest_path, &mount).to_string_lossy()).is_ok()
    } else {
        dest_path.is_dir()
    };
    if is_dir {
        if let Some(name) = Path::new(src).file_name() {
            dest_path.join(name).to_string_lossy().into_owned()
        } else {
            dest.to_string()
        }
    } else {
        dest.to_string()
    }
}

fn dest_side_is_client(dest: &str, cwd: &Path, cfg: &Config) -> bool {
    side_of(dest, cwd, cfg) == Some(Side::Client)
}

fn transfer_one(cfg: &Config, src: &str, dest: &str, opts: &CopyOpts, cwd: &Path, mount: &Path) -> bool {
    let src_side = side_of(src, cwd, cfg);
    let dest_side = side_of(dest, cwd, cfg);
    let (Some(ss), Some(ds)) = (src_side, dest_side) else { return false };
    if ss == ds {
        // Mixed overall but this pair is same-side: use streamed
        // copy-within for client->client, local copy for host->host.
        match ss {
            Side::Client => {
                let from = if Path::new(src).is_absolute() {
                    to_client(Path::new(src), mount).to_string_lossy().into_owned()
                } else {
                    to_client(&cwd.join(src), mount).to_string_lossy().into_owned()
                };
                let to = if Path::new(dest).is_absolute() {
                    to_client(Path::new(dest), mount).to_string_lossy().into_owned()
                } else {
                    to_client(&cwd.join(dest), mount).to_string_lossy().into_owned()
                };
                return copy_within(cfg, &from, &to).is_ok();
            }
            Side::Host => {
                let from = if Path::new(src).is_absolute() { PathBuf::from(src) } else { cwd.join(src) };
                let to = if Path::new(dest).is_absolute() { PathBuf::from(dest) } else { cwd.join(dest) };
                return std::fs::copy(&from, &to).is_ok();
            }
        }
    }
    let final_dest = dest_for(src, dest, cwd, cfg);
    match (ss, ds) {
        (Side::Host, Side::Client) => {
            let host_src = if Path::new(src).is_absolute() { PathBuf::from(src) } else { cwd.join(src) };
            if host_src.is_dir() {
                if !opts.recursive {
                    return false;
                }
                let client_dest = if Path::new(&final_dest).is_absolute() {
                    to_client(Path::new(&final_dest), mount).to_string_lossy().into_owned()
                } else {
                    to_client(&cwd.join(&final_dest), mount).to_string_lossy().into_owned()
                };
                return transfer_dir_host_to_client(cfg, &host_src, &client_dest, opts);
            }
            if opts.no_clobber && client_exists(cfg, &final_dest, cwd, mount) {
                return true;
            }
            let client_dest = if Path::new(&final_dest).is_absolute() {
                to_client(Path::new(&final_dest), mount).to_string_lossy().into_owned()
            } else {
                to_client(&cwd.join(&final_dest), mount).to_string_lossy().into_owned()
            };
            if opts.verbose {
                println!("'{src}' -> '{final_dest}'");
            }
            put_file(cfg, &host_src, &client_dest).is_ok()
        }
        (Side::Client, Side::Host) => {
            let client_src = if Path::new(src).is_absolute() {
                to_client(Path::new(src), mount).to_string_lossy().into_owned()
            } else {
                to_client(&cwd.join(src), mount).to_string_lossy().into_owned()
            };
            // Directory check via DirList.
            if dir_list(cfg, &client_src).is_ok() {
                if !opts.recursive {
                    return false;
                }
                let host_dest = if Path::new(&final_dest).is_absolute() { PathBuf::from(&final_dest) } else { cwd.join(&final_dest) };
                return transfer_dir_client_to_host(cfg, &client_src, &host_dest, opts);
            }
            if opts.no_clobber && Path::new(&final_dest).exists() {
                return true;
            }
            let host_dest = if Path::new(&final_dest).is_absolute() { PathBuf::from(&final_dest) } else { cwd.join(&final_dest) };
            if opts.verbose {
                println!("'{src}' -> '{final_dest}'");
            }
            match get_file(cfg, &client_src, &host_dest, opts.preserve) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("bridge: get {client_src} -> {}: {e}", host_dest.display());
                    false
                }
            }
        }
        _ => false,
    }
}

fn client_exists(cfg: &Config, dest: &str, cwd: &Path, mount: &Path) -> bool {
    let client = if Path::new(dest).is_absolute() {
        to_client(Path::new(dest), mount).to_string_lossy().into_owned()
    } else {
        to_client(&cwd.join(dest), mount).to_string_lossy().into_owned()
    };
    dir_list(cfg, &client).is_ok() || remote_exec_status(cfg, &["/bin/test".into(), "-e".into(), client], "/").is_ok_and(|c| c == 0)
}

fn transfer_dir_host_to_client(cfg: &Config, host_src: &Path, client_dest: &str, _opts: &CopyOpts) -> bool {
    let Ok(entries) = std::fs::read_dir(host_src) else { return false };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let dest = format!("{}/{}", client_dest.trim_end_matches('/'), name);
        if path.is_dir() {
            if !transfer_dir_host_to_client(cfg, &path, &dest, _opts) {
                return false;
            }
        } else if put_file(cfg, &path, &dest).is_err() {
            return false;
        }
    }
    true
}

fn transfer_dir_client_to_host(cfg: &Config, client_src: &str, host_dest: &Path, opts: &CopyOpts) -> bool {
    let _ = std::fs::create_dir_all(host_dest);
    let Ok(entries) = dir_list(cfg, client_src) else { return false };
    for e in entries {
        let child_client = format!("{}/{}", client_src.trim_end_matches('/'), e.name);
        let child_host = host_dest.join(&e.name);
        if e.kind == "directory" {
            if !transfer_dir_client_to_host(cfg, &child_client, &child_host, opts) {
                return false;
            }
        } else if get_file(cfg, &child_client, &child_host, opts.preserve).is_err() {
            return false;
        }
    }
    true
}
