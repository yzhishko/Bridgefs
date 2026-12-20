//! Pure path handling: lexical normalisation, mount classification and
//! translation between host (mount) paths and client paths. No I/O: the
//! one `stat` existence check lives behind a caller-supplied predicate.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Which machine a path argument refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    #[serde(rename = "client")]
    Client,
    #[serde(rename = "host")]
    Host,
}

impl Side {
    pub fn as_str(self) -> &'static str {
        match self { Side::Client => "client", Side::Host => "host" }
    }
    pub fn parse(s: &str) -> Option<Side> {
        match s { "client" => Some(Side::Client), "host" => Some(Side::Host), _ => None }
    }
}

/// Lexically normalise `p`: resolve `.` and `..` without touching the
/// filesystem. Leading `..` components of a relative path are preserved
/// (they may climb above the starting directory); `..` at the root of an
/// absolute path is dropped.
pub fn normalize_path(p: &Path) -> PathBuf {
    let is_abs = p.is_absolute();
    let mut out: Vec<Component> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                match out.last() {
                    Some(Component::Normal(_)) => { out.pop(); }
                    Some(Component::ParentDir) if !is_abs => out.push(Component::ParentDir),
                    Some(_) => {}
                    None if !is_abs => out.push(Component::ParentDir),
                    None => {}
                }
            }
            other => out.push(other),
        }
    }
    let mut result = PathBuf::new();
    if is_abs {
        result.push("/");
    }
    for c in out {
        result.push(c.as_os_str());
    }
    if result.as_os_str().is_empty() {
        result.push(".");
    }
    result
}

/// Join `rel` onto `base` and lexically normalise the result.
pub fn join_normalized(base: &Path, rel: &Path) -> PathBuf {
    if rel.is_absolute() {
        normalize_path(rel)
    } else {
        normalize_path(&base.join(rel))
    }
}

/// Expand a leading `~` or `~/` using `home`. Other `~user` forms are left
/// alone (the client shell expands those itself).
pub fn expand_tilde(arg: &str, home: &Path) -> String {
    if arg == "~" {
        home.to_string_lossy().into_owned()
    } else if let Some(rest) = arg.strip_prefix("~/") {
        home.join(rest).to_string_lossy().into_owned()
    } else {
        arg.to_string()
    }
}

/// True if `path` is at or below `mount`, after lexical normalisation.
pub fn is_under_mount(path: &Path, mount: &Path) -> bool {
    let p = normalize_path(path);
    let m = normalize_path(mount);
    p.starts_with(&m)
}

/// Is this argument path-like? Spec: starts with `/`, `./`, `../` or `~`,
/// or is `.`/`..`. (Existence-relative detection is layered on top by
/// [`classify_arg_with_exists`].)
pub fn is_path_like(arg: &str) -> bool {
    arg.starts_with('/')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg == "."
        || arg == ".."
        || arg == "~"
        || arg.starts_with("~/")
}

/// Classify one path-like argument. `None` means "not a path argument".
pub fn classify_arg(arg: &str, cwd: &Path, mount: &Path, home: &Path) -> Option<Side> {
    classify_arg_with_exists(arg, cwd, mount, home, &|_| false)
}

/// Like [`classify_arg`], but a non-prefixed argument counts as a path if
/// `exists` says it exists relative to `cwd` (one `stat` through the mount
/// or on the host, supplied by the caller).
pub fn classify_arg_with_exists(
    arg: &str,
    cwd: &Path,
    mount: &Path,
    home: &Path,
    exists: &dyn Fn(&Path) -> bool,
) -> Option<Side> {
    if is_path_like(arg) {
        Some(classify_path(arg, cwd, mount, home))
    } else if !arg.is_empty() && exists(&cwd.join(arg)) {
        Some(if is_under_mount(cwd, mount) { Side::Client } else { Side::Host })
    } else {
        None
    }
}

/// Classify a path-like argument (non-path-like arguments classify as Host
/// here; callers should gate on [`is_path_like`] / [`classify_arg`] first).
pub fn classify(arg: &str, cwd: &Path, mount: &Path, home: &Path) -> Side {
    classify_path(arg, cwd, mount, home)
}

pub fn classify_path(arg: &str, cwd: &Path, mount: &Path, home: &Path) -> Side {
    let expanded = expand_tilde(arg, home);
    let resolved = if Path::new(&expanded).is_absolute() {
        normalize_path(Path::new(&expanded))
    } else {
        join_normalized(cwd, Path::new(&expanded))
    };
    if is_under_mount(&resolved, mount) { Side::Client } else { Side::Host }
}

/// Convert a host (mount) path to the client path. Paths inside the mount
/// lose the mount prefix; paths outside are returned lexically normalised
/// and unchanged (callers must check [`is_under_mount`] first).
pub fn to_client(path: &Path, mount: &Path) -> PathBuf {
    let p = normalize_path(path);
    let m = normalize_path(mount);
    match p.strip_prefix(&m) {
        Ok(rest) if rest.as_os_str().is_empty() => PathBuf::from("/"),
        Ok(rest) => PathBuf::from("/").join(rest),
        Err(_) => p,
    }
}

/// Inverse of [`to_client`]: a client path to its mount path.
pub fn from_client(client_path: &Path, mount: &Path) -> PathBuf {
    let c = normalize_path(client_path);
    let m = normalize_path(mount);
    let stripped = c.strip_prefix("/").unwrap_or(&c);
    if stripped.as_os_str().is_empty() {
        m
    } else {
        m.join(stripped)
    }
}

/// Result of translating one argument for a remote run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslatedArg {
    pub text: String,
    pub side: Option<Side>,
    /// Host-side paths are invisible on the client; callers warn.
    pub needs_warning: bool,
}

impl TranslatedArg {
    fn plain(text: String) -> Self {
        TranslatedArg { text, side: None, needs_warning: false }
    }
}

/// Translate one argument for a remote run.
///
/// - Absolute client paths lose the mount prefix; relative client paths are
///   kept verbatim (the remote run starts in the translated cwd).
/// - Host paths are kept (tilde-expanded) and flagged with a warning.
/// - `--name=value` / `-Xvalue` options translate only the value part.
pub fn translate_arg(arg: &str, cwd: &Path, mount: &Path, home: &Path) -> TranslatedArg {
    if let Some(eq) = arg.find('=') {
        let (name, value) = arg.split_at(eq);
        if name.starts_with("--") && is_path_like(&value[1..]) {
            let v = translate_arg(&value[1..], cwd, mount, home);
            let mut out = TranslatedArg::plain(format!("{name}={}", v.text));
            out.side = v.side;
            out.needs_warning = v.needs_warning;
            return out;
        }
    }
    if arg.len() > 2 && arg.starts_with('-') && !arg.starts_with("--") {
        let (name, value) = arg.split_at(2);
        if name.chars().nth(1).map(|c| c.is_ascii_alphabetic()).unwrap_or(false)
            && is_path_like(value)
        {
            let v = translate_arg(value, cwd, mount, home);
            let mut out = TranslatedArg::plain(format!("{name}{}", v.text));
            out.side = v.side;
            out.needs_warning = v.needs_warning;
            return out;
        }
    }
    if !is_path_like(arg) {
        return TranslatedArg::plain(arg.to_string());
    }
    let side = classify_path(arg, cwd, mount, home);
    match side {
        Side::Client => {
            if Path::new(&expand_tilde(arg, home)).is_absolute() {
                TranslatedArg {
                    text: to_client(Path::new(&expand_tilde(arg, home)), mount)
                        .to_string_lossy()
                        .into_owned(),
                    side: Some(Side::Client),
                    needs_warning: false,
                }
            } else {
                // Relative: resolves on the client from the translated cwd.
                TranslatedArg { text: arg.to_string(), side: Some(Side::Client), needs_warning: false }
            }
        }
        Side::Host => TranslatedArg {
            text: expand_tilde(arg, home),
            side: Some(Side::Host),
            needs_warning: true,
        },
    }
}

pub fn translate_args(args: &[String], cwd: &Path, mount: &Path, home: &Path) -> Vec<TranslatedArg> {
    args.iter().map(|a| translate_arg(a, cwd, mount, home)).collect()
}

/// Translate the working directory for a remote run. Outside the mount the
/// client user's home directory is used (spec §Path translation).
pub fn cwd_to_client(cwd: &Path, mount: &Path, client_home: &str) -> (String, Side) {
    if is_under_mount(cwd, mount) {
        (to_client(cwd, mount).to_string_lossy().into_owned(), Side::Client)
    } else {
        (client_home.to_string(), Side::Host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mount() -> PathBuf { PathBuf::from("/home/me/client") }
    fn home() -> PathBuf { PathBuf::from("/home/me") }

    #[test]
    fn normalize_resolves_dot_and_dotdot() {
        assert_eq!(normalize_path(Path::new("/a/./b/../c")), PathBuf::from("/a/c"));
        assert_eq!(normalize_path(Path::new("/../a")), PathBuf::from("/a"));
        assert_eq!(normalize_path(Path::new("../../x")), PathBuf::from("../../x"));
        assert_eq!(normalize_path(Path::new("a/../../b")), PathBuf::from("../b"));
        assert_eq!(normalize_path(Path::new("/")), PathBuf::from("/"));
        assert_eq!(join_normalized(Path::new("/home/me/client/home/me"), Path::new("../../tmp/x")), PathBuf::from("/home/me/client/tmp/x"));
    }

    #[test]
    fn classification_table() {
        let cwd = PathBuf::from("/home/me/client/home/me");
        assert_eq!(classify_arg("~/client/etc/hosts", &cwd, &mount(), &home()), Some(Side::Client));
        assert_eq!(classify_arg("/home/me/client/var/log", &cwd, &mount(), &home()), Some(Side::Client));
        assert_eq!(classify_arg("/etc/hosts", &cwd, &mount(), &home()), Some(Side::Host));
        assert_eq!(classify_arg("~/report.pdf", &cwd, &mount(), &home()), Some(Side::Host));
        assert_eq!(classify_arg("notes.txt", &cwd, &mount(), &home()), None);
        assert_eq!(classify_arg("-la", &cwd, &mount(), &home()), None);
        assert_eq!(classify_arg("../../tmp/x", &cwd, &mount(), &home()), Some(Side::Client));
        // Climbing out of the mount is a host path.
        assert_eq!(classify_arg("../../../../etc/passwd", &cwd, &mount(), &home()), Some(Side::Host));
        // Host cwd: relative paths are host paths.
        let hcwd = PathBuf::from("/home/me");
        assert_eq!(classify_arg("./notes.txt", &hcwd, &mount(), &home()), Some(Side::Host));
    }

    #[test]
    fn existence_based_classification() {
        let cwd = PathBuf::from("/home/me/client/work");
        let exists = |p: &Path| p == Path::new("/home/me/client/work/notes.txt");
        assert_eq!(classify_arg_with_exists("notes.txt", &cwd, &mount(), &home(), &exists), Some(Side::Client));
        assert_eq!(classify_arg_with_exists("missing.txt", &cwd, &mount(), &home(), &exists), None);
    }

    #[test]
    fn translation_table() {
        let cwd = PathBuf::from("/home/me/client/home/me");
        assert_eq!(translate_arg("~/client/etc/hosts", &cwd, &mount(), &home()).text, "/etc/hosts");
        assert_eq!(translate_arg("/home/me/client/var/log", &cwd, &mount(), &home()).text, "/var/log");
        assert_eq!(translate_arg("--config=~/client/srv/app.toml", &cwd, &mount(), &home()).text, "--config=/srv/app.toml");
        assert_eq!(translate_arg("-I/home/me/client/usr/include", &cwd, &mount(), &home()).text, "-I/usr/include");
        assert_eq!(translate_arg("notes.txt", &cwd, &mount(), &home()).text, "notes.txt");
        assert_eq!(translate_arg("../../tmp/x", &cwd, &mount(), &home()).text, "../../tmp/x");
        let host = translate_arg("/etc/hosts", &cwd, &mount(), &home());
        assert_eq!(host.text, "/etc/hosts");
        assert!(host.needs_warning);
        let tilde = translate_arg("~/report.pdf", &cwd, &mount(), &home());
        assert_eq!(tilde.text, "/home/me/report.pdf");
        assert!(tilde.needs_warning);
        assert_eq!(translate_arg("-la", &cwd, &mount(), &home()).text, "-la");
        assert_eq!(translate_arg("*.rs", &cwd, &mount(), &home()).text, "*.rs");
    }

    #[test]
    fn client_round_trip() {
        assert_eq!(from_client(&to_client(Path::new("/home/me/client/usr/bin/ls"), &mount()), &mount()), PathBuf::from("/home/me/client/usr/bin/ls"));
        assert_eq!(to_client(Path::new("/home/me/client"), &mount()), PathBuf::from("/"));
        assert_eq!(from_client(Path::new("/"), &mount()), mount());
        assert_eq!(cwd_to_client(Path::new("/home/me"), &mount(), "/home/alice"), ("/home/alice".to_string(), Side::Host));
    }

    proptest::proptest! {
        #[test]
        fn round_trip_inside_mount(segments in proptest::collection::vec(
            proptest::sample::select(vec!["a", "b", "c", "x1", "y_2", "etc", "home"]),
            0..6)) {
            let mut client = PathBuf::from("/");
            for seg in segments {
                client.push(seg);
            }
            let host = from_client(&client, &mount());
            proptest::prop_assert!(is_under_mount(&host, &mount()));
            proptest::prop_assert_eq!(to_client(&host, &mount()), client);
        }
    }
}
