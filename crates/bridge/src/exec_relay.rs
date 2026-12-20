//! Shared exec relay for `bridge exec` and the shims: send `ExecStart`
//! over a control connection, pump stdin in a thread, forward signals,
//! and copy agent output to this process's stdout/stderr.

use bridge_common::control::{ControlMsg, connect, recv_msg, send_msg};
use bridge_common::Config;
use bridge_proto::{ExitStatus, WinSize};
use bridge_route::filter_env;
use std::io::{IsTerminal, Read, Write};
use std::process::exit;

pub fn is_tty(fd: i32) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

pub fn term_size(fd: i32) -> WinSize {
    let mut ws = libc::winsize { ws_row: 24, ws_col: 80, ws_xpixel: 0, ws_ypixel: 0 };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } != 0 {
        WinSize { rows: 24, cols: 80, xpixel: 0, ypixel: 0 }
    } else {
        WinSize { rows: ws.ws_row, cols: ws.ws_col, xpixel: ws.ws_xpixel, ypixel: ws.ws_ypixel }
    }
}

pub fn run(cfg: &Config, argv: Vec<String>, cwd_client: String) -> anyhow::Result<()> {
    let pty = if std::io::stdout().is_terminal() { Some(term_size(1)) } else { None };
    let env: Vec<(String, String)> = std::env::vars().map(|(k, v)| (k, v)).collect();
    let env = filter_env(&env, &cfg.env.forward);
    let mut stream = connect(&cfg.name)?;
    send_msg(&mut stream, &ControlMsg::ExecStart(bridge_common::control::ExecStart {
        argv, cwd: cwd_client, env, pty,
    }))?;
    let stdin_thread = {
        let mut s = stream.try_clone().map_err(|e| anyhow::anyhow!(e))?;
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
    let signal_thread = {
        let mut s = stream.try_clone().map_err(|e| anyhow::anyhow!(e))?;
        std::thread::spawn(move || {
            if let Ok(mut iterator) = signal_hook::iterator::Signals::new(&[libc::SIGINT, libc::SIGTERM, libc::SIGHUP]) {
                for sig in iterator.forever() {
                    if send_msg(&mut s, &ControlMsg::ExecSignal(sig)).is_err() {
                        return;
                    }
                }
            }
        })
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
                // Do not join the stdin/signal threads: they block on
                // input forever. exit() tears them down with the process.
                let _ = (&stdin_thread, &signal_thread);
                exit(match status {
                    ExitStatus::Code(c) => c,
                    ExitStatus::Signal(n) => 128 + n,
                });
            }
            Ok(ControlMsg::Error { message }) => {
                eprintln!("bridge: {message}");
                exit(255);
            }
            Ok(_) => {}
            Err(_) => {
                eprintln!("bridge: connection to {} lost", cfg.connection.host);
                exit(255);
            }
        }
    }
}
