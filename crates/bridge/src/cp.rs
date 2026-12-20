//! `bridge cp`: streamed copy with resume. Host->client and
//! client->host above the threshold use Put/Get; below it the copy goes
//! through the mount. Client->client uses `CopyWithin` on the agent.

use anyhow::{Context, Result, bail};
use bridge_common::transfer::{copy_within, dir_list, get_file, put_file};
use bridge_common::{Config, find_containing, home_dir};
use bridge_route::{Side, classify_arg_with_exists, to_client};
use std::path::{Path, PathBuf};

fn tr<T>(r: Result<T, String>) -> Result<T> {
    r.map_err(anyhow::Error::msg)
}

pub struct CpOpts {
    pub recursive: bool,
    pub archive: bool,
    pub preserve: bool,
    pub force: bool,
    pub no_clobber: bool,
    pub verbose: bool,
    pub progress: bool,
}

/// True when `path` is a live mount point (via /proc/mounts). When the
/// daemon is control-only (no /dev/fuse), copies must stream instead of
/// going through the mount.
fn is_mountpoint(path: &Path) -> bool {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else { return false };
    let want = path.display().to_string();
    mounts.lines().any(|line| {
        line.split_whitespace().nth(1).map(|m| m == want).unwrap_or(false)
    })
}

fn side_of(path_str: &str, cwd: &Path, cfg: &Config) -> Option<Side> {
    classify_arg_with_exists(path_str, cwd, &cfg.mount_path(), &home_dir(), &|p| p.exists())
}

fn client_path(path_str: &str, cwd: &Path, cfg: &Config) -> String {
    let p = if Path::new(path_str).is_absolute() {
        PathBuf::from(path_str)
    } else {
        cwd.join(path_str)
    };
    to_client(&p, &cfg.mount_path()).to_string_lossy().into_owned()
}

fn dest_is_dir(dest: &str, cwd: &Path, cfg: &Config) -> bool {
    match side_of(dest, cwd, cfg) {
        Some(Side::Client) => dir_list(cfg, &client_path(dest, cwd, cfg)).is_ok(),
        Some(Side::Host) => {
            let p = if Path::new(dest).is_absolute() { PathBuf::from(dest) } else { cwd.join(dest) };
            p.is_dir()
        }
        None => false,
    }
}

fn join_dest(src: &str, dest: &str, cwd: &Path, cfg: &Config) -> String {
    if dest_is_dir(dest, cwd, cfg) {
        if let Some(name) = Path::new(src).file_name() {
            let base = if Path::new(dest).is_absolute() {
                PathBuf::from(dest)
            } else {
                cwd.join(dest)
            };
            return base.join(name).to_string_lossy().into_owned();
        }
    }
    dest.to_string()
}

fn show_progress(opts: &CpOpts, src: &str, dest: &str) {
    if opts.progress || opts.verbose {
        println!("'{src}' -> '{dest}'");
    }
}

pub fn run(args: Vec<String>, opts: CpOpts) -> Result<()> {
    if args.len() < 2 {
        bail!("usage: bridge cp [-r] [-a] [--progress] <src...> <dest>");
    }
    let (dest, srcs) = args.split_last().unwrap();
    let dest = dest.clone();
    let srcs = srcs.to_vec();
    let cwd = std::env::current_dir()?;
    // The config comes from the first path under a mount; otherwise the
    // first argument that is a client path.
    let cfg = srcs.iter()
        .chain(std::iter::once(&dest))
        .find_map(|p| find_containing(Path::new(p)))
        .context("no bridgefs mount contains any path; pass paths under a mount")?;
    let threshold = cfg.large_file_threshold_bytes()?;
    for src in &srcs {
        let final_dest = join_dest(src, &dest, &cwd, &cfg);
        copy_one(&cfg, src, &final_dest, &opts, &cwd, threshold)?;
    }
    Ok(())
}

fn copy_one(cfg: &Config, src: &str, dest: &str, opts: &CpOpts, cwd: &Path, threshold: u64) -> Result<()> {
    let (Some(ss), Some(ds)) = (side_of(src, cwd, cfg), side_of(dest, cwd, cfg)) else {
        bail!("cannot classify {src} / {dest} as host or client paths");
    };
    match (ss, ds) {
        (Side::Host, Side::Host) => {
            let from = if Path::new(src).is_absolute() { PathBuf::from(src) } else { cwd.join(src) };
            let to = if Path::new(dest).is_absolute() { PathBuf::from(dest) } else { cwd.join(dest) };
            if from.is_dir() {
                if !opts.recursive {
                    bail!("omitting directory {src} (use -r)");
                }
                copy_dir_local(&from, &to)?;
            } else {
                std::fs::copy(&from, &to).with_context(|| format!("copying {src} -> {dest}"))?;
            }
        }
        (Side::Client, Side::Client) => {
            let from = client_path(src, cwd, cfg);
            let to = client_path(dest, cwd, cfg);
            if dir_list(cfg, &from).is_ok() {
                if !opts.recursive {
                    bail!("omitting directory {src} (use -r)");
                }
                copy_dir_client(&cfg, &from, &to)?;
            } else {
                tr(copy_within(cfg, &from, &to)).with_context(|| format!("copy-within {from} -> {to}"))?;
            }
        }
        (Side::Host, Side::Client) => {
            let from = if Path::new(src).is_absolute() { PathBuf::from(src) } else { cwd.join(src) };
            if from.is_dir() {
                if !opts.recursive {
                    bail!("omitting directory {src} (use -r)");
                }
                copy_dir_host_to_client(cfg, &from, &client_path(dest, cwd, cfg), opts)?;
            } else {
                show_progress(opts, src, dest);
                let size = std::fs::metadata(&from).map(|m| m.len()).unwrap_or(0);
                if size >= threshold || !is_mountpoint(&cfg.mount_path()) {
                    tr(put_file(cfg, &from, &client_path(dest, cwd, cfg)))
                        .with_context(|| format!("put {src} -> {dest}"))?;
                } else {
                    // Through the mount (FUSE write), fine below threshold.
                    std::fs::copy(&from, Path::new(dest))
                        .with_context(|| format!("copying {src} -> {dest} through the mount"))?;
                }
            }
        }
        (Side::Client, Side::Host) => {
            let from_client = client_path(src, cwd, cfg);
            if dir_list(cfg, &from_client).is_ok() {
                if !opts.recursive {
                    bail!("omitting directory {src} (use -r)");
                }
                let to = if Path::new(dest).is_absolute() { PathBuf::from(dest) } else { cwd.join(dest) };
                copy_dir_client_to_host(cfg, &from_client, &to, opts)?;
            } else {
                let to = if Path::new(dest).is_absolute() { PathBuf::from(dest) } else { cwd.join(dest) };
                show_progress(opts, src, dest);
                // Small files go through the mount; large ones stream.
                // Size comes from the parent listing when available.
                let large = !is_mountpoint(&cfg.mount_path())
                    || parent_size(cfg, &from_client).map(|s| s >= threshold).unwrap_or(true);
                if large {
                    tr(get_file(cfg, &from_client, &to, opts.preserve)).with_context(|| format!("get {src} -> {dest}"))?;
                } else {
                    let host_src = cfg.mount_path().join(from_client.trim_start_matches('/'));
                    std::fs::copy(&host_src, &to)
                        .with_context(|| format!("copying {src} -> {dest} through the mount"))?;
                }
            }
        }
    }
    Ok(())
}

fn parent_size(cfg: &Config, client_path: &str) -> Option<u64> {
    let parent = Path::new(client_path).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into());
    let name = Path::new(client_path).file_name()?.to_string_lossy().into_owned();
    dir_list(cfg, &parent).ok()?.into_iter().find(|e| e.name == name).map(|e| e.size)
}

fn copy_dir_local(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let dest = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_local(&entry.path(), &dest)?;
        } else {
            std::fs::copy(entry.path(), &dest)?;
        }
    }
    Ok(())
}

fn copy_dir_host_to_client(cfg: &Config, from: &Path, client_dest: &str, opts: &CpOpts) -> Result<()> {
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let dest = format!("{}/{}", client_dest.trim_end_matches('/'), entry.file_name().to_string_lossy());
        if entry.file_type()?.is_dir() {
            copy_dir_host_to_client(cfg, &entry.path(), &dest, opts)?;
        } else {
            show_progress(opts, &entry.path().display().to_string(), &dest);
            tr(put_file(cfg, &entry.path(), &dest))?;
        }
    }
    Ok(())
}

fn copy_dir_client_to_host(cfg: &Config, from_client: &str, to: &Path, opts: &CpOpts) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for e in tr(dir_list(cfg, from_client))? {
        let child_client = format!("{}/{}", from_client.trim_end_matches('/'), e.name);
        let child_host = to.join(&e.name);
        if e.kind == "directory" {
            copy_dir_client_to_host(cfg, &child_client, &child_host, opts)?;
        } else {
            show_progress(opts, &child_client, &child_host.display().to_string());
            tr(get_file(cfg, &child_client, &child_host, opts.preserve))?;
        }
    }
    Ok(())
}

fn copy_dir_client(cfg: &Config, from: &str, to: &str) -> Result<()> {
    for e in tr(dir_list(cfg, from))? {
        let child_from = format!("{}/{}", from.trim_end_matches('/'), e.name);
        let child_to = format!("{}/{}", to.trim_end_matches('/'), e.name);
        if e.kind == "directory" {
            copy_dir_client(cfg, &child_from, &child_to)?;
        } else {
            tr(copy_within(cfg, &child_from, &child_to))?;
        }
    }
    Ok(())
}
