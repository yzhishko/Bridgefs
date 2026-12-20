//! Well-known host paths (spec §Architecture / §Lifecycle / §Output log).

use std::path::{Path, PathBuf};

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Expand a leading `~` / `~/` against `home`.
pub fn expand_tilde(path: &str, home: &Path) -> PathBuf {
    if path == "~" {
        home.to_path_buf()
    } else if let Some(rest) = path.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(path)
    }
}

pub fn config_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("bridgefs");
    }
    home_dir().join(".config/bridgefs")
}

/// Control socket for a daemon: `$XDG_RUNTIME_DIR/bridgefs/<name>.sock`
/// (mode `0600`, created by the daemon).
pub fn socket_path(name: &str) -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(xdg).join("bridgefs").join(format!("{name}.sock"));
    }
    std::env::temp_dir().join("bridgefs").join(format!("{name}.sock"))
}

pub fn state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("bridgefs");
    }
    home_dir().join(".local/state/bridgefs")
}

/// Saved remote-run output logs (`log_output = true`).
pub fn runs_dir() -> PathBuf {
    state_dir().join("runs")
}

pub fn run_log_path(run_id: &str) -> PathBuf {
    runs_dir().join(format!("{run_id}.log"))
}

pub fn log_file_path(name: &str) -> PathBuf {
    state_dir().join(format!("{name}.log"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_expansion() {
        let home = PathBuf::from("/home/me");
        assert_eq!(expand_tilde("~/client", &home), PathBuf::from("/home/me/client"));
        assert_eq!(expand_tilde("~", &home), home);
        assert_eq!(expand_tilde("/abs", &home), PathBuf::from("/abs"));
        assert_eq!(expand_tilde("rel", &home), PathBuf::from("rel"));
    }
}
