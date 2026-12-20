//! `bridged` — the client agent. Normally started over SSH by the daemon:
//! `ssh <host> <agent_path> serve --stdio [--root <remote_root>]`.
//! Logs go to stderr; the protocol is on stdin/stdout.

use std::path::PathBuf;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("bridged {} (protocol {})", bridged::VERSION, bridge_proto::PROTOCOL_VERSION);
        return Ok(());
    }
    if args.first().map(|s| s.as_str()) != Some("serve") {
        eprintln!("usage: bridged serve --stdio [--root <path>]");
        eprintln!("       bridged --version");
        std::process::exit(2);
    }
    let (stdio, mut root) = bridged::parse_args(&args[1..])
        .map_err(|e| anyhow::anyhow!(e))?;
    if !stdio {
        anyhow::bail!("bridged serve requires --stdio (protocol runs over stdin/stdout)");
    }
    if root == PathBuf::from("/") {
        if let Ok(v) = std::env::var("BRIDGE_REMOTE_ROOT") {
            if !v.is_empty() {
                root = PathBuf::from(v);
            }
        }
    }
    let filter = std::env::var("BRIDGED_LOG").unwrap_or_else(|_| "info".to_string());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter)),
        )
        .with_writer(std::io::stderr)
        .try_init();
    tracing::info!(root = %root.display(), "bridged starting");
    bridged::serve_stdio(root).await?;
    Ok(())
}
