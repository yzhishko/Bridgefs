//! `bridge-rg` — ripgrep shim. When every path argument is under a
//! bridgefs mount, run `rg` on the client; otherwise exec the host `rg`.

use std::path::Path;
use std::process::{Command, exit};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cwd = std::env::current_dir().unwrap_or_default();
    let cfg = bridge_common::find_containing(&cwd);
    let rg = std::env::var("BRIDGE_RG").unwrap_or_else(|_| "rg".into());
    let path_args: Vec<&String> = argv.iter().filter(|a| {
        a.starts_with('/') || a.starts_with("./") || a.starts_with("../") || a.starts_with('~')
    }).collect();
    let Some(cfg) = cfg else {
        let status = Command::new(&rg).args(&argv).status();
        exit(status.map(|s| s.code().unwrap_or(1)).unwrap_or(1));
    };
    if !path_args.is_empty() && path_args.iter().all(|p| {
        let expanded = bridge_route::expand_tilde(p, &bridge_common::home_dir());
        Path::new(&expanded).starts_with(cfg.mount_path())
    }) {
        let mount = cfg.mount_path();
        let translated: Vec<String> = argv.iter().map(|a| {
            if a.starts_with('/') || a.starts_with("./") || a.starts_with("../") || a.starts_with('~') {
                let expanded = bridge_route::expand_tilde(a, &bridge_common::home_dir());
                if Path::new(&expanded).starts_with(&mount) && Path::new(&expanded).is_absolute() {
                    bridge_route::to_client(Path::new(&expanded), &mount).display().to_string()
                } else {
                    a.clone()
                }
            } else {
                a.clone()
            }
        }).collect();
        let cwd_client = bridge_route::to_client(&cwd, &mount).display().to_string();
        let mut argv_client = vec!["rg".to_string()];
        argv_client.extend(translated);
        exit(bridge::exec_relay::run(&cfg, argv_client, cwd_client)
            .map(|_| 0)
            .unwrap_or_else(|e| {
                eprintln!("bridge-rg: {e}");
                255
            }));
    }
    let status = Command::new(&rg).args(&argv).status();
    exit(status.map(|s| s.code().unwrap_or(1)).unwrap_or(1));
}
