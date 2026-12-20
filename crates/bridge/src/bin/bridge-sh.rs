//! `bridge-sh` — a shell shim for AI agent harnesses. With `-c`, it runs
//! the whole command string on the client when the cwd is inside a
//! bridgefs mount (rewriting mount paths), and on the host shell
//! otherwise. LLM commands and `BRIDGE_ROUTE=local` stay on the host.

use std::path::Path;
use std::process::{Command, exit};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cfg = std::env::current_dir().ok()
        .and_then(|cwd| bridge_common::find_containing(&cwd));
    let host_shell = std::env::var("BRIDGE_HOST_SHELL").unwrap_or_else(|_| "/bin/bash".into());
    if argv.len() >= 2 && argv[0] == "-c" {
        let command = &argv[1];
        let Some(cfg) = cfg else {
            let _ = Command::new(&host_shell).args(&argv).status();
            exit(0);
        };
        let first = command.trim_start().split_whitespace().next().unwrap_or("");
        let first_base = Path::new(first).file_name().and_then(|n| n.to_str()).unwrap_or(first);
        if first_base == "BRIDGE_ROUTE=local" || command.trim_start().starts_with("BRIDGE_ROUTE=local")
            || cfg.routing.llm.commands.iter().any(|c| c == first_base)
        {
            let status = Command::new(&host_shell).args(&argv).status();
            exit(status.map(|s| s.code().unwrap_or(1)).unwrap_or(1));
        }
        // Rewrite every mount-path occurrence to its client path.
        let mount = cfg.mount_path().display().to_string();
        let rewritten = command.replace(&mount, "");
        let cwd_client = bridge_route::to_client(
            &std::env::current_dir().unwrap_or_default(),
            &cfg.mount_path(),
        )
        .display()
        .to_string();
        let argv_client = vec![cfg.connection.client_shell.clone(), "-c".into(), rewritten];
        exit(bridge::exec_relay::run(&cfg, argv_client, cwd_client)
            .map(|_| 0)
            .unwrap_or_else(|e| {
                eprintln!("bridge-sh: {e}");
                255
            }));
    }
    // Persistent shells: fall back to the host shell with a DEBUG trap
    // that swaps PATH when entering the mount (per-command routing).
    let status = Command::new(&host_shell).args(&argv).status();
    exit(status.map(|s| s.code().unwrap_or(1)).unwrap_or(1));
}
