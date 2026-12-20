//! Routing rules, the automatic policy and environment filtering.
//! Pure: every input (including "does this command exist on the host?")
//! is supplied by the caller, so all of this is table-testable.

use crate::path::{Side, is_under_mount};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// A routing decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    #[serde(rename = "remote")]
    Remote,
    #[serde(rename = "local")]
    Local,
    #[serde(rename = "transfer")]
    Transfer,
    #[serde(rename = "ask")]
    Ask,
    #[serde(rename = "deny")]
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Remote => "remote",
            Decision::Local => "local",
            Decision::Transfer => "transfer",
            Decision::Ask => "ask",
            Decision::Deny => "deny",
        }
    }
}

/// An action in a rule / in `[routing].default`. `Auto` means "fall through
/// to the automatic policy".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Action {
    #[serde(rename = "remote")]
    Remote,
    #[serde(rename = "local")]
    Local,
    #[serde(rename = "transfer")]
    Transfer,
    #[serde(rename = "ask")]
    Ask,
    #[serde(rename = "deny")]
    Deny,
    #[serde(rename = "auto")]
    #[default]
    Auto,
}

impl Action {
    pub fn parse(s: &str) -> Option<Action> {
        match s {
            "remote" => Some(Action::Remote),
            "local" => Some(Action::Local),
            "transfer" => Some(Action::Transfer),
            "ask" => Some(Action::Ask),
            "deny" => Some(Action::Deny),
            "auto" => Some(Action::Auto),
            _ => None,
        }
    }
    pub fn to_decision(self) -> Option<Decision> {
        match self {
            Action::Remote => Some(Decision::Remote),
            Action::Local => Some(Decision::Local),
            Action::Transfer => Some(Decision::Transfer),
            Action::Ask => Some(Decision::Ask),
            Action::Deny => Some(Decision::Deny),
            Action::Auto => None,
        }
    }
}

/// Summary of the sides of all path-like arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArgsSummary {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "client")]
    Client,
    #[serde(rename = "host")]
    Host,
    #[serde(rename = "mixed")]
    Mixed,
}

pub fn summarize(sides: &[Option<Side>]) -> ArgsSummary {
    let mut has_client = false;
    let mut has_host = false;
    for s in sides {
        match s {
            Some(Side::Client) => has_client = true,
            Some(Side::Host) => has_host = true,
            None => {}
        }
    }
    match (has_client, has_host) {
        (true, true) => ArgsSummary::Mixed,
        (true, false) => ArgsSummary::Client,
        (false, true) => ArgsSummary::Host,
        (false, false) => ArgsSummary::None,
    }
}

/// One `[[routing.rule]]` table. Every match field that is present must
/// match. Unknown fields are rejected by `deny_unknown_fields`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: Option<String>,
    pub commands: Option<Vec<String>>,
    pub exe: Option<Vec<String>>,
    pub cwd: Option<Side>,
    pub cwd_glob: Option<Vec<String>>,
    pub args: Option<ArgsSummary>,
    pub tty: Option<bool>,
    /// e.g. `"64MiB"`; parsed by [`parse_size`].
    pub min_size: Option<String>,
    pub action: Action,
    /// `false` disables path detection/translation for this command.
    #[serde(default)]
    pub translate: Option<bool>,
}

#[derive(Debug, thiserror::Error)]
pub enum RouteError {
    #[error("invalid glob {pattern:?}: {source}")]
    Glob { pattern: String, source: globset::Error },
    #[error("invalid size {0:?}: expected e.g. 64MiB, 1024, 1.5GiB")]
    Size(String),
    #[error("rule {index} ({name}): invalid min_size {value:?}")]
    RuleSize { index: usize, name: String, value: String },
}

fn compile_globs(patterns: &[String]) -> Result<Option<GlobSet>, RouteError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let g = GlobBuilder::new(p).literal_separator(false).build()
            .map_err(|e| RouteError::Glob { pattern: p.clone(), source: e })?;
        b.add(g);
    }
    Ok(Some(b.build().map_err(|e| RouteError::Glob { pattern: String::new(), source: e })?))
}

fn compile_one(pattern: &str) -> Result<Glob, RouteError> {
    GlobBuilder::new(pattern).literal_separator(false).build()
        .map_err(|e| RouteError::Glob { pattern: pattern.to_string(), source: e })
}

/// A rule with globs and sizes pre-compiled.
#[derive(Clone, Debug)]
pub struct CompiledRule {
    pub rule: Rule,
    pub index: usize,
    pub commands: Option<GlobSet>,
    pub exe: Option<GlobSet>,
    pub cwd_glob: Option<GlobSet>,
    pub min_size_bytes: Option<u64>,
}

impl CompiledRule {
    pub fn matches(&self, inputs: &RouteInputs) -> bool {
        let r = &self.rule;
        if let Some(set) = &self.commands {
            if !set.is_match(&inputs.command) {
                return false;
            }
        }
        if let Some(set) = &self.exe {
            match &inputs.exe_client_path {
                Some(p) if set.is_match(p) => {}
                _ => return false,
            }
        }
        if let Some(cwd) = r.cwd {
            if cwd != inputs.cwd_side {
                return false;
            }
        }
        if let Some(set) = &self.cwd_glob {
            match &inputs.cwd_client_path {
                Some(p) if set.is_match(p) => {}
                _ => return false,
            }
        }
        if let Some(args) = r.args {
            if args != inputs.summary() {
                return false;
            }
        }
        if let Some(tty) = r.tty {
            if tty != inputs.tty {
                return false;
            }
        }
        if let Some(min) = self.min_size_bytes {
            match inputs.total_size {
                Some(size) if size >= min => {}
                _ => return false,
            }
        }
        true
    }

    pub fn display_name(&self) -> String {
        self.rule.name.clone().unwrap_or_else(|| format!("rule #{}", self.index + 1))
    }
}

pub fn compile_rules(rules: &[Rule]) -> Result<Vec<CompiledRule>, RouteError> {
    let mut out = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let commands = match &rule.commands {
            Some(p) => compile_globs(p)?,
            None => None,
        };
        let exe = match &rule.exe {
            Some(p) => compile_globs(p)?,
            None => None,
        };
        let cwd_glob = match &rule.cwd_glob {
            Some(p) => compile_globs(p)?,
            None => None,
        };
        let min_size_bytes = match &rule.min_size {
            Some(s) => Some(parse_size(s).map_err(|_| RouteError::RuleSize {
                index,
                name: rule.name.clone().unwrap_or_else(|| format!("rule #{}", index + 1)),
                value: s.clone(),
            })?),
            None => None,
        };
        out.push(CompiledRule { rule: rule.clone(), index, commands, exe, cwd_glob, min_size_bytes });
    }
    Ok(out)
}

/// Parse a human size: `1024`, `64MiB`, `1.5GiB`, `512KiB`, `2GB`, `1K`.
pub fn parse_size(s: &str) -> Result<u64, RouteError> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len()));
    if num.is_empty() {
        return Err(RouteError::Size(s.to_string()));
    }
    let value: f64 = num.parse().map_err(|_| RouteError::Size(s.to_string()))?;
    if !value.is_finite() || value < 0.0 {
        return Err(RouteError::Size(s.to_string()));
    }
    let mult: f64 = match unit {
        "" | "B" => 1.0,
        "K" | "KB" => 1000.0,
        "KiB" => 1024.0,
        "M" | "MB" => 1000.0 * 1000.0,
        "MiB" => 1024.0 * 1024.0,
        "G" | "GB" => 1000f64.powi(3),
        "GiB" => 1024f64.powi(3),
        "T" | "TB" => 1000f64.powi(4),
        "TiB" => 1024f64.powi(4),
        _ => return Err(RouteError::Size(s.to_string())),
    };
    Ok((value * mult) as u64)
}

/// Everything the router needs to know about one invocation.
#[derive(Clone, Debug)]
pub struct RouteInputs {
    /// Base name of the executable, e.g. `cp`.
    pub command: String,
    /// Client path of the executable, when it came from the mount.
    pub exe_client_path: Option<String>,
    pub cwd: PathBuf,
    pub cwd_side: Side,
    /// Client path of the cwd, only when `cwd_side == Client`.
    pub cwd_client_path: Option<String>,
    /// One entry per original argument; `None` = not path-like.
    pub arg_sides: Vec<Option<Side>>,
    /// Total size of file arguments, measured only when a rule/policy asks.
    pub total_size: Option<u64>,
    pub tty: bool,
    /// `None` = unknown (treated as "exists" by the automatic policy).
    pub host_command_exists: Option<bool>,
    /// `None` = unknown. An executable reached through the mount proves
    /// availability on the client; callers set `Some(true)` for that case.
    pub client_command_exists: Option<bool>,
}

impl RouteInputs {
    pub fn summary(&self) -> ArgsSummary {
        summarize(&self.arg_sides)
    }
    pub fn from_cwd(cwd: &Path, mount: &Path, command: &str) -> RouteInputs {
        let client = is_under_mount(cwd, mount);
        RouteInputs {
            command: command.to_string(),
            exe_client_path: None,
            cwd: cwd.to_path_buf(),
            cwd_side: if client { Side::Client } else { Side::Host },
            cwd_client_path: None,
            arg_sides: Vec::new(),
            total_size: None,
            tty: false,
            host_command_exists: None,
            client_command_exists: None,
        }
    }
}

/// `cp`, `mv` and `install` with mixed arguments take the streamed
/// Transfer path. `rsync`/`scp` deliberately do not: they run locally
/// through the mount (spec §File transfer, "Semantics for cp and mv").
pub const COPY_COMMANDS: &[&str] = &["cp", "mv", "install"];

pub fn is_copy_command(command: &str) -> bool {
    COPY_COMMANDS.contains(&command)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecisionSource {
    Override,
    Llm,
    Rule(usize),
    Default,
    Automatic,
}

#[derive(Clone, Debug)]
pub struct DecisionWithExplanation {
    pub decision: Decision,
    pub source: DecisionSource,
    pub matched_rule: Option<String>,
    /// Human-readable trace, one line per step checked. `bridge route
    /// explain` prints these verbatim.
    pub steps: Vec<String>,
}

fn explain(inputs: &RouteInputs, rules: &[CompiledRule], default: Action, llm_commands: &[String], forced: Option<Side>) -> DecisionWithExplanation {
    let mut steps = Vec::new();
    if let Some(side) = forced {
        let d = if side == Side::Client { Decision::Remote } else { Decision::Local };
        steps.push(format!("BRIDGE_ROUTE={} forces {}", side.as_str(), d.as_str()));
        return DecisionWithExplanation { decision: d, source: DecisionSource::Override, matched_rule: None, steps };
    }
    if llm_commands.iter().any(|c| c == &inputs.command) {
        steps.push(format!("command {} is on the [routing.llm] list: local", inputs.command));
        return DecisionWithExplanation { decision: Decision::Local, source: DecisionSource::Llm, matched_rule: None, steps };
    }
    for compiled in rules {
        if compiled.matches(inputs) {
            steps.push(format!("rule {:?} matched", compiled.display_name()));
            if let Some(d) = compiled.rule.action.to_decision() {
                return DecisionWithExplanation {
                    decision: d, source: DecisionSource::Rule(compiled.index),
                    matched_rule: Some(compiled.display_name()), steps,
                };
            }
            steps.push("rule action is auto: falling through to the automatic policy".to_string());
            break;
        } else {
            steps.push(format!("rule {:?} did not match", compiled.display_name()));
        }
    }
    if default != Action::Auto {
        if let Some(d) = default.to_decision() {
            steps.push(format!("[routing].default = {} applies", default_as_str(default)));
            return DecisionWithExplanation { decision: d, source: DecisionSource::Default, matched_rule: None, steps };
        }
    }
    let d = automatic_policy(inputs);
    steps.push(format!("automatic policy: {}", d.as_str()));
    DecisionWithExplanation { decision: d, source: DecisionSource::Automatic, matched_rule: None, steps }
}

fn default_as_str(a: Action) -> &'static str {
    match a {
        Action::Remote => "remote",
        Action::Local => "local",
        Action::Transfer => "transfer",
        Action::Ask => "ask",
        Action::Deny => "deny",
        Action::Auto => "auto",
    }
}

/// The automatic policy (spec §Routing, "Automatic policy"): client
/// first. A command runs on the client whenever it is available there
/// (its executable came through the mount, or `client_command_exists`
/// says so, or the caller is already inside the mount); only commands
/// that move data between the two sides are kept off the client.
pub fn automatic_policy(inputs: &RouteInputs) -> Decision {
    let summary = inputs.summary();
    // 1. Copy/move: mixed sides stream through the Transfer path;
    //    single-sided invocations run where the data already lives.
    if is_copy_command(&inputs.command) {
        return match summary {
            ArgsSummary::Mixed => Decision::Transfer,
            ArgsSummary::Client => Decision::Remote,
            ArgsSummary::Host => Decision::Local,
            ArgsSummary::None => {
                if inputs.cwd_side == Side::Client { Decision::Remote } else { Decision::Local }
            }
        };
    }
    // 2. rsync/scp transfer data themselves: run locally through the
    //    mount so they see both sides (spec §File transfer).
    if matches!(inputs.command.as_str(), "rsync" | "scp") {
        return Decision::Local;
    }
    // 3. Available on the client: the executable came through the
    //    mount, or the caller confirmed it exists there.
    if inputs.exe_client_path.is_some() || inputs.client_command_exists == Some(true) {
        return Decision::Remote;
    }
    // 4. Already working inside the mount.
    if inputs.cwd_side == Side::Client {
        return Decision::Remote;
    }
    // 5. Not on the host either: try the client, which is the only
    //    place the command could exist.
    if inputs.host_command_exists == Some(false) {
        return Decision::Remote;
    }
    Decision::Local
}

/// Decide where a command runs. `forced` is `BRIDGE_ROUTE` (`remote` /
/// `local`), checked before the LLM list and all user rules.
pub fn decide(
    inputs: &RouteInputs,
    rules: &[CompiledRule],
    default: Action,
    llm_commands: &[String],
    forced: Option<Side>,
) -> DecisionWithExplanation {
    explain(inputs, rules, default, llm_commands, forced)
}

/// Validate every glob in a rule list (used by `config check`).
pub fn validate_rule_globs(rules: &[Rule]) -> Result<(), RouteError> {
    for rule in rules {
        for patterns in [&rule.commands, &rule.exe, &rule.cwd_glob] {
            if let Some(list) = patterns {
                for p in list {
                    compile_one(p)?;
                }
            }
        }
        if let Some(s) = &rule.min_size {
            parse_size(s).map_err(|_| RouteError::RuleSize {
                index: 0,
                name: rule.name.clone().unwrap_or_default(),
                value: s.clone(),
            })?;
        }
    }
    Ok(())
}

/// Names that are never forwarded to the client unless listed one by one
/// (exact, non-glob) in `[env].forward`.
pub fn is_secret_name(name: &str) -> bool {
    name.ends_with("_API_KEY")
        || name.ends_with("_TOKEN")
        || name.ends_with("_SECRET")
        || name.ends_with("_PASSWORD")
        || name.starts_with("AWS_")
}

fn glob_matches(pattern: &str, name: &str) -> bool {
    match Glob::new(pattern) {
        Ok(g) => g.compile_matcher().is_match(name),
        Err(_) => pattern == name,
    }
}

/// Filter host environment for a remote run. Defaults: `TERM`,
/// `COLORTERM`, `LANG`, `TZ` and `LC_*`; plus `[env].forward` patterns.
/// `PATH`, `HOME`, `USER` and `SHELL` come from the client's login
/// environment and are never forwarded.
pub fn filter_env(
    env: &[(String, String)],
    forward: &[String],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in env {
        if matches!(name.as_str(), "PATH" | "HOME" | "USER" | "SHELL") {
            continue;
        }
        let is_default = matches!(name.as_str(), "TERM" | "COLORTERM" | "LANG" | "TZ")
            || name.starts_with("LC_");
        let explicitly_listed = forward.iter().any(|p| !p.contains(['*', '?', '[']) && p == name);
        if is_secret_name(name) && !explicitly_listed {
            continue;
        }
        let forwarded = is_default || forward.iter().any(|p| glob_matches(p, name));
        if forwarded {
            out.push((name.clone(), value.clone()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn inputs(command: &str, cwd_side: Side, sides: &[Option<Side>]) -> RouteInputs {
        RouteInputs {
            command: command.into(),
            exe_client_path: None,
            cwd: PathBuf::from("/home/me"),
            cwd_side,
            cwd_client_path: if cwd_side == Side::Client { Some("/home/me".into()) } else { None },
            arg_sides: sides.to_vec(),
            total_size: None,
            tty: false,
            host_command_exists: Some(true),
            client_command_exists: None,
        }
    }

    fn rule(action: Action) -> Rule {
        Rule { name: None, commands: None, exe: None, cwd: None, cwd_glob: None, args: None, tty: None, min_size: None, action, translate: None }
    }

    #[test]
    fn parse_size_table() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("64MiB").unwrap(), 64 * 1024 * 1024);
        assert_eq!(parse_size("1GiB").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_size("512KiB").unwrap(), 512 * 1024);
        assert_eq!(parse_size("1.5GiB").unwrap(), (1.5 * 1024f64.powi(3)) as u64);
        assert_eq!(parse_size("2GB").unwrap(), 2_000_000_000);
        assert!(parse_size("12XB").is_err());
        assert!(parse_size("").is_err());
        assert!(parse_size("-1").is_err());
    }

    #[test]
    fn automatic_policy_table() {
        use ArgsSummary::*;
        // Client first: client args/cwd, or availability on the client.
        assert_eq!(automatic_policy(&inputs("ls", Side::Client, &[Some(Side::Client)])), Decision::Remote);
        assert_eq!(automatic_policy(&inputs("make", Side::Client, &[])), Decision::Remote);
        assert_eq!(automatic_policy(&inputs("ls", Side::Host, &[Some(Side::Host)])), Decision::Local);
        let mut i = inputs("ls", Side::Host, &[Some(Side::Host)]);
        i.client_command_exists = Some(true);
        assert_eq!(automatic_policy(&i), Decision::Remote);
        let mut i = inputs("ls", Side::Host, &[Some(Side::Host)]);
        i.exe_client_path = Some("/usr/bin/ls".into());
        assert_eq!(automatic_policy(&i), Decision::Remote);
        // Mixed non-transfer commands run on the client too (host paths
        // are translated and warned about), when the exe is a client one.
        let mut i = inputs("cat", Side::Host, &[Some(Side::Host), Some(Side::Client)]);
        i.exe_client_path = Some("/bin/cat".into());
        assert_eq!(automatic_policy(&i), Decision::Remote);
        // Copy/move: mixed -> transfer; single-sided -> where the data lives.
        assert_eq!(automatic_policy(&inputs("cp", Side::Host, &[Some(Side::Host), Some(Side::Client)])), Decision::Transfer);
        assert_eq!(automatic_policy(&inputs("mv", Side::Client, &[Some(Side::Host), Some(Side::Client)])), Decision::Transfer);
        assert_eq!(automatic_policy(&inputs("cp", Side::Host, &[Some(Side::Client)])), Decision::Remote);
        assert_eq!(automatic_policy(&inputs("cp", Side::Host, &[Some(Side::Host)])), Decision::Local);
        assert_eq!(automatic_policy(&inputs("rsync", Side::Host, &[Some(Side::Host), Some(Side::Client)])), Decision::Local);
        assert_eq!(automatic_policy(&inputs("scp", Side::Host, &[Some(Side::Host)])), Decision::Local);
        // Host args, no host command -> remote
        let mut i = inputs("frobnicate", Side::Host, &[Some(Side::Host)]);
        i.host_command_exists = Some(false);
        assert_eq!(automatic_policy(&i), Decision::Remote);
        let _ = (None, Client, Host, Mixed);
    }

    #[test]
    fn rules_first_match_wins_and_all_fields_must_match() {
        let mut r1 = rule(Action::Local);
        r1.name = Some("GUI".into());
        r1.commands = Some(vec!["code".into()]);
        let mut r2 = rule(Action::Remote);
        r2.name = Some("fallback".into());
        r2.commands = Some(vec!["code".into(), "ls".into()]);
        let compiled = compile_rules(&[r1, r2]).unwrap();
        let d = decide(&inputs("code", Side::Client, &[]), &compiled, Action::Auto, &[], None);
        assert_eq!(d.decision, Decision::Local);
        assert_eq!(d.matched_rule.as_deref(), Some("GUI"));
        let d = decide(&inputs("ls", Side::Client, &[]), &compiled, Action::Auto, &[], None);
        assert_eq!(d.decision, Decision::Remote);
    }

    #[test]
    fn rule_fields_cwd_args_tty_min_size_exe_glob() {
        let mut r = rule(Action::Remote);
        r.cwd = Some(Side::Client);
        r.args = Some(ArgsSummary::Mixed);
        r.tty = Some(true);
        r.min_size = Some("64MiB".into());
        r.exe = Some(vec!["/usr/bin/**".into()]);
        let compiled = compile_rules(&[r]).unwrap();
        let mut i = inputs("cp", Side::Client, &[Some(Side::Host), Some(Side::Client)]);
        i.exe_client_path = Some("/usr/bin/cp".into());
        i.tty = true;
        i.total_size = Some(64 * 1024 * 1024);
        assert_eq!(decide(&i, &compiled, Action::Auto, &[], None).decision, Decision::Remote);
        i.tty = false;
        assert_eq!(decide(&i, &compiled, Action::Auto, &[], None).decision, Decision::Transfer);
        i.tty = true;
        i.total_size = Some(1024);
        assert_eq!(decide(&i, &compiled, Action::Auto, &[], None).decision, Decision::Transfer);
    }

    #[test]
    fn override_beats_llm_beats_rules() {
        let mut r = rule(Action::Deny);
        r.commands = Some(vec!["claude".into()]);
        let compiled = compile_rules(&[r]).unwrap();
        let llm = vec!["claude".to_string()];
        assert_eq!(
            decide(&inputs("claude", Side::Client, &[]), &compiled, Action::Auto, &llm, Some(Side::Client)).decision,
            Decision::Remote
        );
        assert_eq!(
            decide(&inputs("claude", Side::Client, &[]), &compiled, Action::Auto, &llm, None).decision,
            Decision::Local
        );
    }

    #[test]
    fn rule_auto_and_default() {
        let mut r = rule(Action::Auto);
        r.commands = Some(vec!["make".into()]);
        let compiled = compile_rules(&[r]).unwrap();
        assert_eq!(
            decide(&inputs("make", Side::Client, &[]), &compiled, Action::Auto, &[], None).decision,
            Decision::Remote
        );
        assert_eq!(
            decide(&inputs("make", Side::Host, &[]), &compiled, Action::Local, &[], None).decision,
            Decision::Local
        );
    }

    #[test]
    fn deny_and_ask_actions() {
        let mut r = rule(Action::Ask);
        r.commands = Some(vec!["sudo".into()]);
        let compiled = compile_rules(&[r]).unwrap();
        assert_eq!(decide(&inputs("sudo", Side::Client, &[]), &compiled, Action::Auto, &[], None).decision, Decision::Ask);
    }

    #[test]
    fn env_filtering_blocks_secrets_and_identity() {
        let env: Vec<(String, String)> = [
            ("TERM", "xterm-256color"), ("PATH", "/usr/bin"), ("HOME", "/home/me"),
            ("AWS_SECRET_ACCESS_KEY", "x"), ("GITHUB_TOKEN", "x"), ("MY_API_KEY", "x"),
            ("EDITOR", "vim"), ("LC_ALL", "C.UTF-8"), ("CUSTOM_TOKEN", "x"),
        ].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let got = filter_env(&env, &["EDITOR".to_string(), "GIT_*".to_string()]);
        let names: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, vec!["TERM", "EDITOR", "LC_ALL"]);
        // Exact listing unblocks exactly one secret.
        let got = filter_env(&env, &["CUSTOM_TOKEN".to_string()]);
        assert!(got.iter().any(|(k, _)| k == "CUSTOM_TOKEN"));
        assert!(!got.iter().any(|(k, _)| k == "MY_API_KEY"));
    }

    #[test]
    fn invalid_glob_and_size_are_errors() {
        let mut r = rule(Action::Remote);
        r.commands = Some(vec!["[".into()]);
        assert!(compile_rules(&[r]).is_err());
        let mut r = rule(Action::Remote);
        r.min_size = Some("banana".into());
        assert!(compile_rules(&[r]).is_err());
    }
}
