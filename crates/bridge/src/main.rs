//! `bridge` — the only command users type. Mount/unmount, status, `cp`,
//! `exec`, `route explain`, shell setup, `doctor` and agent install.
//! Talks to running daemons through their control sockets.

mod cp;
mod exec_relay;

use anyhow::{Context, Result, bail};
use bridge_common::control::{ControlMsg, connect, recv_msg, request, send_msg};
use bridge_common::paths::socket_path;
use bridge_common::{Config, config_path, find_containing, home_dir, load_all, run_log_path};
use bridge_route::{RouteInputs, Side, classify_arg_with_exists, decide, to_client};
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Parser)]
#[command(name = "bridge", version, about = "Mount a second Linux machine as a folder; run its programs from the host")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the daemon for one config and mount it.
    Mount { name: String, #[arg(long)] foreground: bool },
    /// Stop new execs, wait up to 10 s for running ones, unmount.
    Umount { name: String },
    /// Show connection state, round-trip time, exec mode, running processes.
    Status { name: Option<String> },
    /// List running remote processes.
    Ps { name: Option<String> },
    /// Print or follow a run's saved output (needs `log_output = true`).
    Logs { #[arg(long, short = 'f')] follow: bool, run_id: String },
    /// Run a command on the client from anywhere, without the mount.
    Exec { name: String, #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)] cmd: Vec<String> },
    /// Streamed copy with resume; paths under the mount are client paths.
    Cp {
        #[arg(short = 'r', long)] recursive: bool,
        #[arg(short = 'a', long)] archive: bool,
        #[arg(short = 'p', long)] preserve: bool,
        #[arg(short = 'f', long)] force: bool,
        #[arg(short = 'n', long)] no_clobber: bool,
        #[arg(short = 'v', long)] verbose: bool,
        #[arg(long)] progress: bool,
        #[arg(required = true, num_args = 2..)] args: Vec<String>,
    },
    /// Routing explanations and config checks.
    #[command(subcommand)]
    Route(RouteCommands),
    /// Print the shell hook to `eval` from the shell's startup file.
    ShellInit { shell: Shell },
    /// Copy the right `bridged` build to the client.
    InstallAgent { name: String },
    /// Validate a config file.
    #[command(subcommand)]
    Config(ConfigCommands),
    /// Check SSH, agent version, /dev/fuse, fusermount3, exec detection.
    Doctor { name: String, #[arg(long)] harness: bool },
    /// Forward a client port to localhost over the SSH connection.
    Forward { name: String, port: u16 },
    /// Internal: print the PATH prefix for the current directory's mount.
    #[command(hide = true, name = "_inside-mount")]
    InsideMount,
}

#[derive(Subcommand)]
enum RouteCommands {
    /// Show the routing decision and why, without running anything.
    Explain { #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)] cmd: Vec<String> },
}

#[derive(Subcommand)]
enum ConfigCommands {
    Check { name: String },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Shell {
    Bash,
    Zsh,
    Fish,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Mount { name, foreground } => cmd_mount(&name, foreground),
        Commands::Umount { name } => cmd_umount(&name),
        Commands::Status { name } => cmd_status(name.as_deref()),
        Commands::Ps { name } => cmd_ps(name.as_deref()),
        Commands::Logs { follow, run_id } => cmd_logs(follow, &run_id),
        Commands::Exec { name, cmd } => cmd_exec(&name, &cmd),
        Commands::Cp { recursive, archive, preserve, force, no_clobber, verbose, progress, args } => {
            cp::run(args, cp::CpOpts { recursive: recursive || archive, archive, preserve, force, no_clobber, verbose, progress })
        }
        Commands::Route(RouteCommands::Explain { cmd }) => cmd_route_explain(&cmd),
        Commands::ShellInit { shell } => {
            print!("{}", match shell {
                Shell::Bash => include_str!("../../../shell/bash.sh"),
                Shell::Zsh => include_str!("../../../shell/zsh.sh"),
                Shell::Fish => include_str!("../../../shell/fish.fish"),
            });
            Ok(())
        }
        Commands::InstallAgent { name } => cmd_install_agent(&name),
        Commands::Config(ConfigCommands::Check { name }) => cmd_config_check(&name),
        Commands::Doctor { name, harness } => cmd_doctor(&name, harness),
        Commands::Forward { name, port } => cmd_forward(&name, port),
        Commands::InsideMount => {
            let cwd = std::env::current_dir()?;
            if let Some(cfg) = find_containing(&cwd) {
                let mount = cfg.mount_path();
                let prefix: Vec<String> = cfg.routing.path_dirs.iter()
                    .map(|d| {
                        // `~/...` is relative to the client's home;
                        // absolute entries are client paths under the mount.
                        let client = if d == "~" {
                            cfg.client_home()
                        } else if let Some(rest) = d.strip_prefix("~/") {
                            format!("{}/{}", cfg.client_home().trim_end_matches('/'), rest)
                        } else {
                            d.clone()
                        };
                        mount.join(client.trim_start_matches('/')).display().to_string()
                    })
                    .collect();
                println!("{}", prefix.join(":"));
            }
            Ok(())
        }
    }
}

fn sibling_binary(name: &str, env_var: &str) -> Result<PathBuf> {
    if let Ok(p) = std::env::var(env_var) {
        return Ok(PathBuf::from(p));
    }
    let exe = std::env::current_exe()?;
    Ok(exe.parent().map(|d| d.join(name)).unwrap_or_else(|| PathBuf::from(name)))
}

fn ping_rtt(name: &str) -> Option<f64> {
    let start = std::time::Instant::now();
    let mut s = connect(name).ok()?;
    send_msg(&mut s, &ControlMsg::Ping).ok()?;
    match recv_msg(&mut s) {
        Ok(ControlMsg::Pong) => Some(start.elapsed().as_secs_f64() * 1000.0),
        _ => None,
    }
}

fn cmd_mount(name: &str, foreground: bool) -> Result<()> {
    let cfg = Config::load(name)?;
    let config_path = config_path(name);
    let bridgefs = sibling_binary("bridgefs", "BRIDGEFS_BIN")?;
    if !std::path::Path::new("/dev/fuse").exists() {
        eprintln!("bridge: warning: /dev/fuse not found — mounting will fail on this host");
    }
    std::fs::create_dir_all(cfg.mount_path()).context("creating mount point")?;
    let log_path = bridge_common::log_file_path(name);
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let log_file = std::fs::OpenOptions::new().create(true).append(true).open(&log_path)?;
    let mut cmd = Command::new(&bridgefs);
    cmd.args(["--config", &config_path.display().to_string(), "--name", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log_file));
    if foreground {
        let status = cmd.status()?;
        if !status.success() {
            bail!("bridgefs exited with {status}");
        }
        return Ok(());
    }
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("starting bridgefs daemon")?;
    // Wait for the control socket.
    for _ in 0..150 {
        if socket_path(name).exists() && cfg.mount_path().is_dir() {
            break;
        }
        if child.try_wait()?.is_some() {
            bail!("bridgefs exited during startup; see {}", log_path.display());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !socket_path(name).exists() {
        bail!("daemon did not create its control socket in time; see {}", log_path.display());
    }
    let rtt = ping_rtt(name).map(|ms| format!("{ms:.1} ms")).unwrap_or_else(|| "?".into());
    println!(
        "mounted {name} at {} (exec mode: {}, rtt {rtt})",
        cfg.mount_path().display(),
        cfg.mount.exec_mode.as_str()
    );
    Ok(())
}

fn cmd_umount(name: &str) -> Result<()> {
    match request(name, &ControlMsg::Umount) {
        Ok(_) => {}
        Err(e) => bail!("cannot reach daemon {name}: {e}"),
    }
    for _ in 0..150 {
        if !socket_path(name).exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // The daemon may have exited without detaching the mount if it was
    // busy (e.g. a shell's cwd is inside it). Lazy-detach any leftover
    // entry so a fresh `mount` does not trip over a dead mount point.
    if let Ok(cfg) = Config::load(name) {
        let mount = cfg.mount_path();
        if std::fs::read_to_string("/proc/mounts").map(|m| m.lines().any(|l| l.split_whitespace().nth(1) == Some(mount.to_str().unwrap_or("")))).unwrap_or(false) {
            let status = Command::new("fusermount3").args(["-uz", &mount.to_string_lossy()]).status();
            match status {
                Ok(s) if s.success() => eprintln!("bridge: force-detached stale mount at {}", mount.display()),
                _ => eprintln!("bridge: warning: {} is still mounted; cd out of it and run `fusermount3 -uz {}`", mount.display(), mount.display()),
            }
        }
    }
    println!("unmounted {name}");
    Ok(())
}

fn resolve_running_name(name: Option<&str>) -> Result<String> {
    if let Some(n) = name {
        return Ok(n.to_string());
    }
    let running: Vec<String> = load_all().iter()
        .filter(|c| socket_path(&c.name).exists())
        .map(|c| c.name.clone())
        .collect();
    match running.len() {
        1 => Ok(running.into_iter().next().unwrap()),
        0 => bail!("no daemon is running; pass a name or run `bridge mount <name>`"),
        _ => bail!("multiple daemons running ({}); pass a name", running.join(", ")),
    }
}

fn cmd_status(name: Option<&str>) -> Result<()> {
    let name = resolve_running_name(name)?;
    let ControlMsg::StatusInfo(info) = request(&name, &ControlMsg::Status)? else {
        bail!("unexpected status reply");
    };
    let rtt = ping_rtt(&name).map(|ms| format!("{ms:.1} ms")).unwrap_or_else(|| "n/a".into());
    println!("{} ({})", info.name, info.host);
    println!("  connected: {}", if info.connected { "yes" } else { "no (reconnecting)" });
    println!("  rtt: {rtt}");
    println!("  exec mode: {}", info.exec_mode);
    println!("  mount: {}", info.mount_path);
    println!("  uptime: {} s", info.uptime_secs);
    println!("  open files: {}", info.open_files);
    println!("  running: {}", info.running.len());
    for r in &info.running {
        println!("    {} pid {} {}", r.run_id, r.pid, r.command);
    }
    if let (Some(v), Some(arch)) = (info.agent_version, info.agent_arch) {
        println!("  agent: protocol {v} ({arch})");
    }
    Ok(())
}

fn cmd_ps(name: Option<&str>) -> Result<()> {
    let name = resolve_running_name(name)?;
    let ControlMsg::PsList(list) = request(&name, &ControlMsg::Ps)? else {
        bail!("unexpected ps reply");
    };
    if list.is_empty() {
        println!("no running remote processes");
        return Ok(());
    }
    for r in list {
        println!("{}  pid {}  {}", r.run_id, r.pid, r.command);
    }
    Ok(())
}

fn cmd_logs(follow: bool, run_id: &str) -> Result<()> {
    if !follow {
        let ControlMsg::LogsData(content) = request_by_id(run_id)? else {
            bail!("no log for {run_id} (log_output must be true)");
        };
        print!("{content}");
        return Ok(());
    }
    let path = run_log_path(run_id);
    let mut offset = 0u64;
    loop {
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.len() > offset {
                let mut f = std::fs::File::open(&path)?;
                use std::io::{Read, Seek};
                f.seek(std::io::SeekFrom::Start(offset))?;
                let mut buf = Vec::new();
                f.read_to_end(&mut buf)?;
                offset += buf.len() as u64;
                print!("{}", String::from_utf8_lossy(&buf));
                std::io::stdout().flush()?;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn request_by_id(run_id: &str) -> Result<ControlMsg> {
    // Logs are per-daemon; try each running daemon in turn.
    for cfg in load_all() {
        if socket_path(&cfg.name).exists() {
            if let Ok(reply) = request(&cfg.name, &ControlMsg::Logs { run_id: run_id.into() }) {
                if !matches!(reply, ControlMsg::Error { .. }) {
                    return Ok(reply);
                }
            }
        }
    }
    bail!("no log for {run_id} (log_output must be true)")
}

fn host_command_exists(command: &str) -> bool {
    if command.contains('/') {
        return Path::new(command).is_file();
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path_var).any(|dir| dir.join(command).is_file())
}

fn cmd_route_explain(cmd: &[String]) -> Result<()> {
    if cmd.is_empty() {
        bail!("usage: bridge route explain -- <cmd...>");
    }
    let cwd = std::env::current_dir()?;
    let cfg = find_containing(&cwd)
        .or_else(|| cmd.iter().map(Path::new).find_map(find_containing))
        .or_else(|| std::env::var("BRIDGEFS_NAME").ok().and_then(|n| Config::load(&n).ok()))
        .context("no bridgefs config found for this directory; set BRIDGEFS_NAME")?;
    let mount = cfg.mount_path();
    let exe = &cmd[0];
    let command = Path::new(exe).file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let arg_sides: Vec<Option<Side>> = cmd[1..].iter()
        .map(|a| classify_arg_with_exists(a, &cwd, &mount, &home_dir(), &|p| p.exists()))
        .collect();
    let cwd_side = if cwd.starts_with(&mount) { Side::Client } else { Side::Host };
    let inputs = RouteInputs {
        command: command.clone(),
        exe_client_path: if Path::new(exe).starts_with(&mount) {
            Some(to_client(Path::new(exe), &mount).to_string_lossy().into_owned())
        } else {
            None
        },
        cwd: cwd.clone(),
        cwd_side,
        cwd_client_path: if cwd_side == Side::Client {
            Some(to_client(&cwd, &mount).to_string_lossy().into_owned())
        } else {
            None
        },
        arg_sides,
        total_size: None,
        tty: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        host_command_exists: Some(host_command_exists(&command)),
        client_command_exists: Path::new(exe).starts_with(&mount).then_some(true),
    };
    let forced = match std::env::var("BRIDGE_ROUTE").as_deref() {
        Ok("remote") => Some(Side::Client),
        Ok("local") => Some(Side::Host),
        _ => None,
    };
    let result = decide(&inputs, &cfg.compiled_rules()?, cfg.routing.default, &cfg.routing.llm.commands, forced);
    println!("command: {command}");
    println!("cwd: {} ({})", cwd.display(), cwd_side.as_str());
    println!("args summary: {:?}", inputs.summary());
    for step in &result.steps {
        println!("  {step}");
    }
    if let Some(rule) = &result.matched_rule {
        println!("matched rule: {rule}");
    }
    println!("decision: {}", result.decision.as_str());
    Ok(())
}

fn cmd_exec(name: &str, cmd: &[String]) -> Result<()> {
    let cfg = Config::load(name)?;
    let cwd = std::env::current_dir()?;
    let mount = cfg.mount_path();
    let (argv, cwd_client) = if Path::new(&cmd[0]).starts_with(&mount) {
        let exe_client = to_client(Path::new(&cmd[0]), &mount).to_string_lossy().into_owned();
        let mut argv = vec![exe_client];
        argv.extend(cmd[1..].iter().map(|a| {
            // Translate mount-prefixed arguments the same way bridge-run does.
            if Path::new(a).starts_with(&mount) {
                to_client(Path::new(a), &mount).to_string_lossy().into_owned()
            } else {
                a.clone()
            }
        }));
        let cwd_client = if cwd.starts_with(&mount) {
            to_client(&cwd, &mount).to_string_lossy().into_owned()
        } else {
            cfg.client_home()
        };
        (argv, cwd_client)
    } else {
        let cwd_client = if cwd.starts_with(&mount) {
            to_client(&cwd, &mount).to_string_lossy().into_owned()
        } else {
            cfg.client_home()
        };
        (cmd.to_vec(), cwd_client)
    };
    exec_relay::run(&cfg, argv, cwd_client)
}

fn cmd_install_agent(name: &str) -> Result<()> {
    let cfg = Config::load(name)?;
    let bridged = sibling_binary("bridged", "BRIDGED_BIN")?;
    if !bridged.exists() {
        bail!("bridged binary not found at {} (build the workspace or set BRIDGED_BIN)", bridged.display());
    }
    let data = std::fs::read(&bridged)?;
    let hash = blake3::hash(&data).to_hex();
    println!("installing {} (blake3 {}) to {} on {}", bridged.display(), hash, cfg.connection.agent_path, cfg.connection.host);
    let status = Command::new("scp")
        .arg(&bridged)
        .arg(format!("{}:{}", cfg.connection.host, cfg.connection.agent_path))
        .status()
        .context("running scp")?;
    if !status.success() {
        bail!("scp failed with {status}");
    }
    let out = Command::new("ssh")
        .arg(&cfg.connection.host)
        .arg(format!("{} --version", cfg.connection.agent_path))
        .output()
        .context("verifying agent")?;
    if out.status.success() {
        println!("agent installed: {}", String::from_utf8_lossy(&out.stdout).trim());
    } else {
        eprintln!("bridge: warning: could not verify the installed agent ({} --version failed)", cfg.connection.agent_path);
    }
    println!("blake3 {hash}");
    Ok(())
}

fn cmd_config_check(name: &str) -> Result<()> {
    let cfg = Config::load(name)?;
    println!("config {name}: ok (host {}, mount {})", cfg.connection.host, cfg.mount_path().display());
    println!("rules (in order):");
    if cfg.routing.rules.is_empty() {
        println!("  (none — automatic policy only)");
    }
    for (i, rule) in cfg.routing.rules.iter().enumerate() {
        println!("  {}. {}: action={:?} commands={:?} args={:?} cwd={:?} cwd_glob={:?} tty={:?} min_size={:?}",
            i + 1, rule.name.clone().unwrap_or_else(|| format!("rule #{}", i + 1)),
            rule.action, rule.commands, rule.args, rule.cwd, rule.cwd_glob, rule.tty, rule.min_size);
    }
    Ok(())
}

fn which(prog: &str) -> bool {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path_var).any(|d| d.join(prog).is_file())
}

fn cmd_doctor(name: &str, harness: bool) -> Result<()> {
    let mut ok = true;
    let mut check = |label: &str, pass: bool, fix: &str| {
        if pass {
            println!("ok   {label}");
        } else {
            println!("FAIL {label} — {fix}");
            ok = false;
        }
    };
    check("/dev/fuse exists", Path::new("/dev/fuse").exists(), "install the fuse package / load the fuse module");
    check("fusermount3 in PATH", which("fusermount3") || which("fusermount"), "install fuse3");
    check("ssh in PATH", which("ssh"), "install OpenSSH client");
    let cfg = match Config::load(name) {
        Ok(c) => {
            println!("ok   config {name} loads");
            c
        }
        Err(e) => {
            println!("FAIL config {name} loads — {e}");
            return Ok(());
        }
    };
    if cfg.connection.transport == bridge_common::Transport::Stdio {
        check("agent binary exists", cfg.agent_path_local().exists(), "build bridged and set [connection].agent_path");
    } else {
        let ssh_ok = Command::new("ssh")
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", &cfg.connection.host, "true"])
            .stdout(Stdio::null()).stderr(Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false);
        check("SSH connection to host", ssh_ok, "check your SSH config / keys for this host");
        let agent_ok = Command::new("ssh")
            .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", &cfg.connection.host, &format!("{} --version", cfg.connection.agent_path)])
            .stdout(Stdio::null()).stderr(Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false);
        check("agent responds on client", agent_ok, "run `bridge install-agent {name}`");
    }
    println!("exec mode: {} (daemon logs which detection mode is active at startup)", cfg.mount.exec_mode.as_str());
    if socket_path(name).exists() {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(socket_path(name)).map(|m| m.permissions().mode() & 0o777);
        check("control socket is mode 0600", mode.is_ok_and(|m| m == 0o600), "the daemon creates it 0600; check permissions");
    } else {
        println!("note control socket not present (daemon not running)");
    }
    if harness {
        check("bridge-sh in PATH", which("bridge-sh"), "install bridge-sh next to `bridge`");
        let mount = cfg.mount_path();
        if mount.is_dir() {
            let out = Command::new("bridge-sh").args(["-c", "hostname"]).current_dir(&mount).output();
            match out {
                Ok(o) if o.status.success() => {
                    let host = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    let local = Command::new("hostname").output().map(|x| String::from_utf8_lossy(&x.stdout).trim().to_string()).unwrap_or_default();
                    println!("harness: bridge-sh -c hostname inside mount -> {host} (local: {local})");
                    if host != local {
                        println!("ok   bridge-sh routes inside the mount to the client");
                    } else {
                        println!("note bridge-sh reported the local hostname — check the mount and daemon");
                    }
                }
                _ => println!("note could not run bridge-sh inside the mount"),
            }
        }
    }
    if !ok {
        bail!("doctor found problems (see above)");
    }
    Ok(())
}

fn cmd_forward(name: &str, port: u16) -> Result<()> {
    let cfg = Config::load(name)?;
    println!("forwarding localhost:{port} -> {}:localhost:{port} (Ctrl-C to stop)", cfg.connection.host);
    let status = Command::new("ssh")
        .args(["-N", "-L", &format!("localhost:{port}:localhost:{port}"), "-o", "ExitOnForwardFailure=yes", &cfg.connection.host])
        .status()?;
    if !status.success() {
        bail!("ssh forward exited with {status}");
    }
    Ok(())
}
