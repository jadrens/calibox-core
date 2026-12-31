//! Web panel that manages calibox-core on a server. It runs beside the core, so it still answers
//! when the core is stopped.

mod auth;
mod core;
mod error;
mod file;
mod server;
mod settings;
mod tls;

use std::{path::PathBuf, process::Command};

use anyhow::{Context, Result, bail, ensure};
use rand::{Rng, rngs::OsRng};

use settings::Settings;

const HELP: &str = "\
Web panel that manages calibox-core on a server

calibox-panel [-c file]                    run the panel
calibox-panel setup [-c file] [-l address] create its settings and a password, and start it
calibox-panel password [-c file]           set a new random password

  -c, --config   settings of the panel, default /etc/calibox/panel.yaml
  -l, --listen   address and port, default 127.0.0.1:19191. Other machines need HTTPS to reach it
  -V, --version  show the version
  -h, --help     show this help
";

fn main() -> Result<()> {
    let mut path = PathBuf::from("/etc/calibox/panel.yaml");
    let mut listen = None;
    let mut command = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().with_context(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "-c" | "--config" => path = value()?.into(),
            "-l" | "--listen" => {
                let text = value()?;
                listen = Some(
                    text.parse()
                        .with_context(|| format!("invalid address {text}"))?,
                );
            }
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("calibox-panel {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "setup" | "password" if command.is_none() => command = Some(arg),
            _ => bail!("unknown argument {arg}; see calibox-panel --help"),
        }
    }
    ensure!(
        listen.is_none() || command.as_deref() == Some("setup"),
        "--listen belongs to setup"
    );
    match command.as_deref() {
        Some("setup") => {
            let listen = listen.unwrap_or(settings::DEFAULT_LISTEN.parse()?);
            setup(&path, listen)
        }
        Some(_) => new_password(&path),
        None => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(server::run(path)),
    }
}

fn systemctl(args: &[&str]) -> Result<()> {
    let status = Command::new("systemctl").args(args).status()?;
    ensure!(status.success(), "systemctl {} failed", args.join(" "));
    Ok(())
}

fn has_systemd() -> bool {
    std::path::Path::new("/run/systemd/system").exists()
}

fn setup(path: &std::path::Path, listen: std::net::SocketAddr) -> Result<()> {
    ensure!(
        !path.exists(),
        "{} exists; change it in the panel, or run calibox-panel password for a new password",
        path.display()
    );
    let password = settings::random_password();
    let settings = Settings::new(listen, &password)?;
    settings.validate()?;
    if !settings.config.exists() {
        let secret: u128 = OsRng.r#gen();
        let first = format!(
            "version: 2\n\napi:\n  enable: true\n  listen: 127.0.0.1:19090\n  secret: '{secret:032x}'\n\n\
             inbounds:\n  - name: local\n    type: socks5\n    listen: 127.0.0.1:1080\n\nroute:\n  - MATCH,DIRECT\n"
        );
        settings::write_private(&settings.config, first.as_bytes())?;
        println!("Created {}", settings.config.display());
    }
    if settings.tls() {
        tls::acceptor(&settings, path)?;
    }
    settings.save(path)?;
    let address = if listen.ip().is_unspecified() {
        format!("https://<server>:{}/", listen.port())
    } else {
        server::url(&settings)
    };
    println!("Address:  {address}\nPassword: {password}");
    if settings.tls() {
        println!(
            "The panel made its own certificate, so the browser warns once. Its SHA-256 is\n{}",
            tls::fingerprint(path)?
        );
    } else {
        println!(
            "Only this machine can reach it. From another one: ssh -L {0}:{1} <server>",
            listen.port(),
            listen
        );
    }
    if has_systemd() {
        systemctl(&["enable", "--now", "calibox-panel.service"])?;
        println!("The panel is running and starts with the system.");
        if systemctl(&["enable", "--now", &settings.service]).is_err() {
            println!("The core did not start. The logs in the panel tell why.");
        }
    }
    Ok(())
}

fn new_password(path: &std::path::Path) -> Result<()> {
    let mut settings = Settings::load(path)?;
    let password = settings::random_password();
    settings.password = settings::hash(&password)?;
    settings.save(path)?;
    println!("Password: {password}");
    if has_systemd() {
        systemctl(&["try-restart", "calibox-panel.service"])?;
    }
    Ok(())
}
