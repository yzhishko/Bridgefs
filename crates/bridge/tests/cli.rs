//! CLI tests that need no daemon: config validation, shell hooks and
//! `route explain` (which is pure routing + local stat).

use std::process::{Command, Output};

fn run_with_home(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bridge"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_RUNTIME_DIR", home.join("run"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env_remove("BRIDGEFS_NAME")
        .env_remove("BRIDGE_ROUTE")
        .output()
        .expect("run bridge")
}

fn write_config(home: &std::path::Path, name: &str, body: &str) {
    let dir = home.join(".config/bridgefs");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{name}.toml")), body).unwrap();
}

const STDIO_CONFIG: &str = r#"
[connection]
host = "loopback"
transport = "stdio"
agent_path = "/usr/bin/true"
remote_root = "/tmp/client-root"
client_home = "/"
[mount]
path = "~/client"
exec_mode = "auto"
[routing]
[[routing.rule]]
name = "GUI on host"
commands = ["code"]
action = "local"
"#;

#[test]
fn config_check_accepts_valid_and_rejects_typos() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), "devbox", STDIO_CONFIG);
    let out = run_with_home(dir.path(), &["config", "check", "devbox"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("GUI on host"));

    write_config(dir.path(), "bad", "[connection]\nhost = \"h\"\nhosst = \"typo\"\n");
    let out = run_with_home(dir.path(), &["config", "check", "bad"]);
    assert!(!out.status.success());
}

#[test]
fn shell_init_prints_hooks() {
    let dir = tempfile::tempdir().unwrap();
    for (shell, needle) in [("bash", "_bridgefs_path_swap"), ("zsh", "add-zsh-hook"), ("fish", "--on-variable PWD")] {
        let out = run_with_home(dir.path(), &["shell-init", shell]);
        assert!(out.status.success(), "{shell}");
        assert!(String::from_utf8_lossy(&out.stdout).contains(needle), "{shell}");
    }
}

#[test]
fn route_explain_uses_rules_and_automatic_policy() {
    let dir = tempfile::tempdir().unwrap();
    // Mount is ~/client under the fake HOME.
    std::fs::create_dir_all(dir.path().join("client")).unwrap();
    write_config(dir.path(), "devbox", STDIO_CONFIG);
    let mount = dir.path().join("client").display().to_string();

    // `code` hits the first rule.
    let out = Command::new(env!("CARGO_BIN_EXE_bridge"))
        .args(["route", "explain", "--", "code"])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("BRIDGEFS_NAME", "devbox")
        .env_remove("BRIDGE_ROUTE")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("decision: local"), "{stdout}");
    assert!(stdout.contains("GUI on host"), "{stdout}");

    // A client-only command from the mount cwd routes remote.
    let out = Command::new(env!("CARGO_BIN_EXE_bridge"))
        .args(["route", "explain", "--", "ls", &format!("{mount}/etc")])
        .current_dir(&mount)
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env_remove("BRIDGE_ROUTE")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("decision: remote"), "{stdout}");
}

#[test]
fn help_lists_subcommands() {
    let out = Command::new(env!("CARGO_BIN_EXE_bridge")).arg("--help").output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    for cmd in ["mount", "umount", "status", "ps", "logs", "exec", "cp", "route", "shell-init", "install-agent", "config", "doctor", "forward"] {
        assert!(stdout.contains(cmd), "missing {cmd}");
    }
}
