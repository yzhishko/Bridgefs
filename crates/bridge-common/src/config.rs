//! One TOML file per client at `~/.config/bridgefs/<name>.toml`
//! (spec §Configuration). Unknown keys are an error, not a warning, so a
//! typo in a rule field cannot silently disable a rule.

use crate::paths::{config_dir, expand_tilde, home_dir, socket_path};
use bridge_route::{Action, CompiledRule, Rule, compile_rules, parse_size, validate_rule_globs};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config file {path} not found")]
    NotFound { path: PathBuf },
    #[error("cannot read config {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    #[error("invalid TOML in {path}: {source}")]
    Parse { path: PathBuf, source: toml::de::Error },
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("routing error: {0}")]
    Route(#[from] bridge_route::RouteError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Transport {
    #[serde(rename = "ssh")]
    #[default]
    Ssh,
    /// Spawn `agent_path` directly as a local child process (loopback /
    /// testing; no SSH). The agent serves `remote_root` from this machine.
    #[serde(rename = "stdio")]
    Stdio,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ExecMode {
    #[serde(rename = "auto")]
    #[default]
    Auto,
    #[serde(rename = "stub-always")]
    StubAlways,
    #[serde(rename = "off")]
    Off,
}

impl ExecMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ExecMode::Auto => "auto",
            ExecMode::StubAlways => "stub-always",
            ExecMode::Off => "off",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum UidMap {
    #[serde(rename = "current-user")]
    #[default]
    CurrentUser,
    #[serde(rename = "none")]
    None,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub host: String,
    #[serde(default = "default_agent_path")]
    pub agent_path: String,
    #[serde(default = "default_remote_root")]
    pub remote_root: String,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default = "default_client_shell")]
    pub client_shell: String,
    /// Client home used when a remote run starts outside the mount.
    /// Empty means: derive `/home/<ssh user>` from `host`, else `/root`.
    #[serde(default)]
    pub client_home: String,
    #[serde(default = "default_io_timeout_ms")]
    pub io_timeout_ms: u64,
    #[serde(default)]
    pub ssh_options: Vec<String>,
}

impl Default for Connection {
    fn default() -> Self {
        Connection {
            host: String::new(),
            agent_path: default_agent_path(),
            remote_root: default_remote_root(),
            transport: Transport::default(),
            client_shell: default_client_shell(),
            client_home: String::new(),
            io_timeout_ms: default_io_timeout_ms(),
            ssh_options: Vec::new(),
        }
    }
}

fn default_agent_path() -> String { "~/.local/bin/bridged".into() }
fn default_remote_root() -> String { "/".into() }
fn default_client_shell() -> String { "/bin/bash".into() }
fn default_io_timeout_ms() -> u64 { 30_000 }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    #[serde(default = "default_mount_path")]
    pub path: String,
    #[serde(default)]
    pub exec_mode: ExecMode,
    #[serde(default = "default_attr_ttl_ms")]
    pub attr_ttl_ms: u64,
    #[serde(default)]
    pub uid_map: UidMap,
    #[serde(default = "default_exclude")]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub allow_other: bool,
    /// Shebang interpreter written into every exec stub.
    #[serde(default = "default_bridge_run_path")]
    pub bridge_run_path: String,
}

impl Default for Mount {
    fn default() -> Self {
        Mount {
            path: default_mount_path(),
            exec_mode: ExecMode::default(),
            attr_ttl_ms: default_attr_ttl_ms(),
            uid_map: UidMap::default(),
            exclude: default_exclude(),
            allow_other: false,
            bridge_run_path: default_bridge_run_path(),
        }
    }
}

fn default_mount_path() -> String { "~/client".into() }
fn default_attr_ttl_ms() -> u64 { 1000 }
fn default_exclude() -> Vec<String> {
    ["/proc", "/sys", "/dev", "/run"].iter().map(|s| s.to_string()).collect()
}
fn default_bridge_run_path() -> String { "/usr/local/bin/bridge-run".into() }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    #[serde(default)]
    pub log_output: bool,
    #[serde(default = "default_log_retention_days")]
    pub log_retention_days: u64,
}

impl Default for Output {
    fn default() -> Self {
        Output { log_output: false, log_retention_days: default_log_retention_days() }
    }
}

fn default_log_retention_days() -> u64 { 7 }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Env {
    #[serde(default)]
    pub forward: Vec<String>,
}

impl Default for Env {
    fn default() -> Self { Env { forward: Vec::new() } }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Llm {
    #[serde(default = "default_llm_commands")]
    pub commands: Vec<String>,
}

impl Default for Llm {
    fn default() -> Self { Llm { commands: default_llm_commands() } }
}

fn default_llm_commands() -> Vec<String> {
    ["claude", "codex", "gemini", "aider", "llm", "openai"]
        .iter().map(|s| s.to_string()).collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    #[serde(default)]
    pub default: Action,
    #[serde(default = "default_path_dirs")]
    pub path_dirs: Vec<String>,
    #[serde(default = "default_large_file_threshold")]
    pub large_file_threshold: String,
    #[serde(default = "default_true")]
    pub warn_mixed: bool,
    #[serde(default)]
    pub llm: Llm,
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
}

impl Default for Routing {
    fn default() -> Self {
        Routing {
            default: Action::Auto,
            path_dirs: default_path_dirs(),
            large_file_threshold: default_large_file_threshold(),
            warn_mixed: true,
            llm: Llm::default(),
            rules: Vec::new(),
        }
    }
}

fn default_path_dirs() -> Vec<String> {
    // `~` expands to the client's home (see `bridge _inside-mount`).
    // User-local installs (npm, cargo, uv, ...) live there, ahead of
    // system dirs, as on a normal client login.
    ["~/.local/bin", "/usr/local/bin", "/usr/bin", "/bin"]
        .iter().map(|s| s.to_string()).collect()
}
fn default_large_file_threshold() -> String { "64MiB".into() }
fn default_true() -> bool { true }

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Set by the loader from the file name; not part of the TOML.
    #[serde(skip)]
    pub name: String,
    #[serde(default)]
    pub connection: Connection,
    #[serde(default)]
    pub mount: Mount,
    #[serde(default)]
    pub output: Output,
    #[serde(default)]
    pub env: Env,
    #[serde(default)]
    pub routing: Routing,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            name: String::new(),
            connection: Connection::default(),
            mount: Mount::default(),
            output: Output::default(),
            env: Env::default(),
            routing: Routing::default(),
        }
    }
}

impl Config {
    pub fn from_str(name: &str, text: &str) -> Result<Config, ConfigError> {
        let mut cfg: Config = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: config_path(name),
            source: e,
        })?;
        cfg.name = name.to_string();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_file(path: &Path) -> Result<Config, ConfigError> {
        let name = path
            .file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let text = std::fs::read_to_string(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ConfigError::NotFound { path: path.to_path_buf() }
            } else {
                ConfigError::Read { path: path.to_path_buf(), source: e }
            }
        })?;
        let mut cfg: Config = toml::from_str(&text).map_err(|e| ConfigError::Parse {
            path: path.to_path_buf(),
            source: e,
        })?;
        cfg.name = name;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(name: &str) -> Result<Config, ConfigError> {
        Self::load_file(&config_path(name))
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.connection.host.trim().is_empty() {
            return Err(ConfigError::Invalid("[connection].host is required".into()));
        }
        if self.mount.path.trim().is_empty() {
            return Err(ConfigError::Invalid("[mount].path is required".into()));
        }
        // Parses threshold, globs and rule sizes.
        parse_size(&self.routing.large_file_threshold)
            .map_err(|_| ConfigError::Invalid(format!(
                "invalid [routing].large_file_threshold {:?}", self.routing.large_file_threshold)))?;
        validate_rule_globs(&self.routing.rules)?;
        for rule in &self.routing.rules {
            if let Some(s) = &rule.min_size {
                parse_size(s).map_err(|_| ConfigError::Invalid(format!(
                    "invalid min_size {s:?} in rule {:?}", rule.name)))?;
            }
        }
        Ok(())
    }

    pub fn compiled_rules(&self) -> Result<Vec<CompiledRule>, ConfigError> {
        Ok(compile_rules(&self.routing.rules)?)
    }

    /// Absolute mount path with `~` expanded.
    pub fn mount_path(&self) -> PathBuf {
        expand_tilde(&self.mount.path, &home_dir())
    }

    pub fn socket_path(&self) -> PathBuf {
        socket_path(&self.name)
    }

    pub fn large_file_threshold_bytes(&self) -> Result<u64, ConfigError> {
        parse_size(&self.routing.large_file_threshold).map_err(Into::into)
    }

    /// Client home for remote runs started outside the mount.
    pub fn client_home(&self) -> String {
        if !self.connection.client_home.is_empty() {
            return self.connection.client_home.clone();
        }
        if let Some((user, _)) = self.connection.host.split_once('@') {
            return format!("/home/{user}");
        }
        "/root".into()
    }

    /// Local path of the agent for `stdio` transport.
    pub fn agent_path_local(&self) -> PathBuf {
        expand_tilde(&self.connection.agent_path, &home_dir())
    }

    /// True when `path` (host path) is at or below this config's mount.
    pub fn contains(&self, path: &Path) -> bool {
        path.starts_with(self.mount_path())
    }
}

pub fn config_path(name: &str) -> PathBuf {
    config_dir().join(format!("{name}.toml"))
}

/// All configs in the config directory, sorted by name. Unreadable or
/// invalid files are skipped (callers that need errors use `Config::load`).
pub fn load_all() -> Vec<Config> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(config_dir()) else { return out };
    let mut paths: Vec<PathBuf> = entries.flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml"))
        .collect();
    paths.sort();
    for p in paths {
        if let Ok(cfg) = Config::load_file(&p) {
            out.push(cfg);
        }
    }
    out
}

/// The config whose mount contains `path`, if any.
pub fn find_containing(path: &Path) -> Option<Config> {
    load_all().into_iter().find(|c| c.contains(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config_uses_defaults() {
        let cfg = Config::from_str("devbox", "[connection]\nhost = \"devbox\"\n").unwrap();
        assert_eq!(cfg.name, "devbox");
        assert_eq!(cfg.mount.path, "~/client");
        assert_eq!(cfg.mount.exec_mode, ExecMode::Auto);
        assert_eq!(cfg.mount.attr_ttl_ms, 1000);
        assert_eq!(cfg.mount.exclude, vec!["/proc", "/sys", "/dev", "/run"]);
        assert_eq!(cfg.routing.default, Action::Auto);
        assert_eq!(cfg.routing.large_file_threshold, "64MiB");
        assert_eq!(cfg.client_home(), "/root");
    }

    #[test]
    fn full_config_parses() {
        let text = r#"
[connection]
host = "me@devbox"
agent_path = "~/.local/bin/bridged"
remote_root = "/"
[mount]
path = "~/client"
exec_mode = "stub-always"
attr_ttl_ms = 500
uid_map = "none"
exclude = ["/proc"]
allow_other = true
[output]
log_output = true
[env]
forward = ["EDITOR", "GIT_*"]
[routing]
default = "auto"
path_dirs = ["/usr/local/bin", "/usr/bin", "/bin"]
large_file_threshold = "64MiB"
warn_mixed = true
[[routing.rule]]
name = "GUI editors open on the host"
commands = ["code", "subl"]
action = "local"
[[routing.rule]]
name = "Big copies use streamed transfer"
commands = ["cp", "mv"]
args = "mixed"
action = "transfer"
"#;
        let cfg = Config::from_str("devbox", text).unwrap();
        assert_eq!(cfg.client_home(), "/home/me");
        assert_eq!(cfg.routing.rules.len(), 2);
        assert_eq!(cfg.compiled_rules().unwrap().len(), 2);
        assert_eq!(cfg.large_file_threshold_bytes().unwrap(), 64 * 1024 * 1024);
    }

    #[test]
    fn unknown_keys_are_errors() {
        assert!(Config::from_str("x", "[connection]\nhost=\"h\"\nhosst=\"typo\"\n").is_err());
        assert!(Config::from_str("x", "[routing]\n[[routing.rule]]\ncommandz=[\"ls\"]\naction=\"local\"\n").is_err());
        assert!(Config::from_str("x", "[connection]\n").is_err()); // missing host
    }

    #[test]
    fn bad_rule_glob_and_size_are_errors() {
        assert!(Config::from_str("x", "[connection]\nhost=\"h\"\n[[routing.rule]]\ncommands=[\"[\"]\naction=\"local\"\n").is_err());
        assert!(Config::from_str("x", "[connection]\nhost=\"h\"\n[[routing.rule]]\ncommands=[\"cp\"]\nmin_size=\"banana\"\naction=\"transfer\"\n").is_err());
    }
}
