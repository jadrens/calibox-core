use anyhow::{Context, Result};
use std::path::PathBuf;
use tracing_subscriber::{EnvFilter, prelude::*};
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())),
        )
        .with(calibox_webapi::monitor::LogLayer::default())
        .init();
    let mut path = PathBuf::from("config.yaml");
    let mut check = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => path = args.next().context("missing config path")?.into(),
            "-t" | "--check" => check = true,
            "-h" | "--help" => {
                println!("{} [-c config.yaml] [--check]", env!("CARGO_PKG_NAME"));
                return Ok(());
            }
            "-V" | "--version" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ => anyhow::bail!("unknown option {arg}"),
        }
    }
    calibox::run_cli(&path, check).await
}
