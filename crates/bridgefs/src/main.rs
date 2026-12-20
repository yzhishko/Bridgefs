//! `bridgefs --config <path> --name <name>`

use std::path::PathBuf;

fn main() -> anyhow::Result<()> {
    let mut config: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config = args.next().map(PathBuf::from),
            "--name" => name = args.next(),
            "-h" | "--help" => {
                println!("Usage: bridgefs --config <path> --name <name>\n\nMounts a client filesystem via FUSE (started by `bridge mount`).");
                return Ok(());
            }
            other => {
                anyhow::bail!("unknown argument {other}");
            }
        }
    }
    let config = config.ok_or_else(|| anyhow::anyhow!("--config is required"))?;
    let name = name.ok_or_else(|| anyhow::anyhow!("--name is required"))?;
    bridgefs::run(&config, &name)
}
