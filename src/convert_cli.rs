//! `calibox-core convert`: turns Clash, Xray and sing-box files into calibox-core files.

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use calibox_convert::{Format, Options};

const USAGE: &str = "calibox-core convert [options] [input]

Converts a Clash, Xray or sing-box configuration, or an older calibox-core one, to the current
format of calibox-core.
Reads standard input when input is missing or '-'.

  -o, --output <path>   write to a file instead of standard output
      --from <format>   clash, xray, sing-box or calibox; detected by default
      --work-dir <dir>  where RULE-SET and LUA files are looked up
      --vpn             for unprivileged use behind an Android VPN
      --no-defaults     do not add a missing controller, DNS servers or groups
      --no-ipv6         turn off IPv6 in DNS";

pub fn run(args: impl Iterator<Item = String>) -> Result<()> {
    let mut args = args;
    let mut input: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut format: Option<Format> = None;
    let mut opts = Options::default();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .with_context(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "-o" | "--output" => output = Some(value()?.into()),
            "--from" => {
                let name = value()?;
                format = if name == "auto" {
                    None
                } else {
                    Some(name.parse()?)
                };
            }
            "--work-dir" => opts.work_dir = Some(value()?.into()),
            "--vpn" => opts.vpn = true,
            "--no-defaults" => opts.defaults = false,
            "--no-ipv6" => opts.ipv6 = false,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other if other.starts_with('-') && other != "-" => bail!("unknown option {other}"),
            _ if input.is_some() => bail!("only one input can be converted at a time"),
            _ => input = Some(arg),
        }
    }

    let text = match input.as_deref() {
        None | Some("-") => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            text
        }
        Some(path) => {
            std::fs::read_to_string(path).with_context(|| format!("cannot read {path}"))?
        }
    };
    let converted = calibox_convert::convert(&text, format, &opts)?;
    for warning in &converted.warnings {
        eprintln!("warning: {warning}");
    }
    let native = converted.format == Format::Calibox && !text.trim_start().starts_with('{');
    let yaml = if native { text } else { converted.to_yaml() };
    let yaml = calibox_config::version::upgrade(&yaml)?;
    calibox_config::Config::parse(Path::new("converted.yaml"), &yaml)
        .context("converted configuration failed validation")?;
    match output {
        Some(path) => write_private(&path, yaml.as_bytes())
            .with_context(|| format!("cannot write {}", path.display()))?,
        None => std::io::stdout().write_all(yaml.as_bytes())?,
    }
    Ok(())
}

/// The result holds credentials. The file is replaced in one step and is private to its owner.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // `NamedTempFile` is created with mode 0600 on Unix.
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(data)?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    Ok(())
}
