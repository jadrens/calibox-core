//! The core: its program, its systemd service and its web API.

use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    process::Output,
    time::Duration,
};

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{net::TcpStream, process::Command, time::timeout};

use crate::{error::Error, settings::Settings};

/// systemd itself gives up on a service after 90 seconds.
const COMMAND: Duration = Duration::from_secs(120);

async fn run(program: &Path, args: &[&str]) -> Result<Output, Error> {
    let name = program.display();
    let output = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    match timeout(COMMAND, output).await {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(error)) => Err(Error::Internal(format!("cannot run {name}: {error}"))),
        Err(_) => Err(Error::Internal(format!("{name} takes too long"))),
    }
}

fn message(output: &Output) -> String {
    let text = String::from_utf8_lossy(&output.stderr);
    let text = plain(text.trim());
    text.strip_prefix("Error: ").unwrap_or(&text).to_owned()
}

/// Text without terminal colors.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
        } else if chars.next() == Some('[') {
            chars.by_ref().find(|c| ('@'..='~').contains(c));
        }
    }
    out
}

pub async fn version(settings: &Settings) -> Option<String> {
    let output = run(&settings.core, &["-V"]).await.ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (output.status.success() && !text.is_empty()).then_some(text)
}

/// Lets the core check a configuration. The copy is next to the real one, for relative paths.
pub async fn check(settings: &Settings, content: &str) -> Result<(), Error> {
    let dir = settings.config.parent().unwrap_or(Path::new("/"));
    let copy = || -> std::io::Result<_> {
        let mut file = tempfile::Builder::new()
            .prefix(".calibox-check-")
            .suffix(".yaml")
            .tempfile_in(dir)?;
        file.write_all(content.as_bytes())?;
        Ok(file)
    };
    let file = copy()
        .map_err(|error| Error::Internal(format!("cannot write to {}: {error}", dir.display())))?;
    let path = file
        .path()
        .to_str()
        .ok_or_else(|| Error::Internal("the configuration needs a UTF-8 path".into()))?;
    let output = run(&settings.core, &["--check", "-c", path]).await?;
    if output.status.success() {
        return Ok(());
    }
    let reason = message(&output).replace(path, "config.yaml");
    Err(Error::BadRequest(if reason.is_empty() {
        format!("calibox-core --check failed: {}", output.status)
    } else {
        reason
    }))
}

#[derive(Serialize)]
pub struct Service {
    /// `active`, `inactive`, `failed`, `activating`, …
    pub state: String,
    /// Starts with the system.
    pub enabled: bool,
}

async fn systemctl(args: &[&str]) -> Result<Output, Error> {
    if !Path::new("/run/systemd/system").exists() && cfg!(not(test)) {
        return Err(Error::Internal("this system does not run systemd".into()));
    }
    run(Path::new("systemctl"), args).await
}

pub async fn service(settings: &Settings) -> Result<Service, Error> {
    let args = [
        "show",
        "-p",
        "ActiveState,UnitFileState",
        "--",
        &settings.service,
    ];
    let output = systemctl(&args).await?;
    let text = String::from_utf8_lossy(&output.stdout);
    let value = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or_default()
    };
    Ok(Service {
        state: value("ActiveState").to_owned(),
        enabled: value("UnitFileState").starts_with("enabled"),
    })
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
}

pub async fn control(settings: &Settings, action: Action) -> Result<(), Error> {
    let verb = match action {
        Action::Start => "start",
        Action::Stop => "stop",
        Action::Restart => "restart",
        Action::Enable => "enable",
        Action::Disable => "disable",
    };
    let starts = matches!(action, Action::Start | Action::Restart);
    if starts {
        // Otherwise systemd refuses after a few failures in a row.
        let _ = systemctl(&["reset-failed", "--", &settings.service]).await;
    }
    let output = systemctl(&[verb, "--", &settings.service]).await?;
    if output.status.success() {
        return Ok(());
    }
    let mut reason = format!("systemctl {verb}: {}", message(&output));
    if starts && let Ok(logs) = logs(settings, 200, None).await {
        let errors: Vec<_> = logs
            .lines
            .iter()
            .filter(|line| line.level == "error")
            .collect();
        for line in errors.iter().skip(errors.len().saturating_sub(3)) {
            reason += "\n";
            reason += &line.text;
        }
    }
    Err(Error::Internal(reason))
}

#[derive(Serialize)]
pub struct Line {
    /// Microseconds since 1970.
    time: u64,
    level: &'static str,
    text: String,
}

#[derive(Serialize)]
pub struct Logs {
    lines: Vec<Line>,
    /// Where the next request continues.
    cursor: Option<String>,
}

pub async fn logs(settings: &Settings, count: u32, after: Option<&str>) -> Result<Logs, Error> {
    let count = count.clamp(1, 2000).to_string();
    let after = after.map(|cursor| format!("--after-cursor={cursor}"));
    let mut args = vec![
        "--no-pager",
        "-q",
        "-o",
        "json",
        "-n",
        &count,
        "-u",
        &settings.service,
    ];
    args.extend(after.as_deref());
    let output = run(Path::new("journalctl"), &args).await?;
    if !output.status.success() {
        return Err(Error::Internal(format!("journalctl: {}", message(&output))));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let entries = text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok());
    let mut logs = Logs {
        lines: Vec::new(),
        cursor: None,
    };
    for entry in entries {
        logs.cursor = entry["__CURSOR"].as_str().map(str::to_owned);
        logs.lines.push(line(&entry));
    }
    Ok(logs)
}

fn line(entry: &Value) -> Line {
    let message = match &entry["MESSAGE"] {
        // Text with control characters, such as colors.
        Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .map(|b| b.as_u64().unwrap_or(0) as u8)
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        message => message.as_str().unwrap_or_default().to_owned(),
    };
    let text = plain(&message);
    // The core writes `<time>  INFO <text>`. systemd has a priority of its own.
    let mut words = text.trim_start().splitn(2, char::is_whitespace);
    let head = words.next().unwrap_or_default();
    let rest = words.next().unwrap_or_default().trim_start();
    let named = head
        .starts_with(|c: char| c.is_ascii_digit())
        .then(|| rest.split_once(' '))
        .flatten()
        .and_then(|(word, rest)| {
            let level = match word {
                "ERROR" => "error",
                "WARN" => "warning",
                "INFO" => "info",
                "DEBUG" | "TRACE" => "debug",
                _ => return None,
            };
            Some((level, rest.to_owned()))
        });
    let (level, text) = named.unwrap_or_else(|| {
        let priority = entry["PRIORITY"].as_str().and_then(|p| p.parse().ok());
        let level = match priority.unwrap_or(6) {
            0..=3 => "error",
            _ if text.starts_with("Error: ") => "error",
            4 => "warning",
            7 => "debug",
            _ => "info",
        };
        (level, text)
    });
    Line {
        time: entry["__REALTIME_TIMESTAMP"]
            .as_str()
            .and_then(|time| time.parse().ok())
            .unwrap_or(0),
        level,
        text,
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Config {
    api: Option<Api>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Api {
    enable: bool,
    listen: Option<SocketAddr>,
    secret: Option<String>,
}

fn api(settings: &Settings) -> Result<(SocketAddr, Option<String>), Error> {
    let text = std::fs::read_to_string(&settings.config)
        .map_err(|error| Error::Unavailable(format!("cannot read the configuration: {error}")))?;
    let config: Config = serde_yaml_ng::from_str(&text)
        .map_err(|_| Error::Unavailable("the configuration is not valid YAML".into()))?;
    let api = config.api.unwrap_or_default();
    if !api.enable {
        return Err(Error::Unavailable(
            "api.enable is off in the configuration".into(),
        ));
    }
    let mut listen = api
        .listen
        .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 19090)));
    match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => listen.set_ip(Ipv4Addr::LOCALHOST.into()),
        IpAddr::V6(ip) if ip.is_unspecified() => listen.set_ip(Ipv6Addr::LOCALHOST.into()),
        _ => {}
    }
    Ok((
        listen,
        api.secret.filter(|secret| !secret.trim().is_empty()),
    ))
}

/// Passes a request on to the web API of the core, also for a WebSocket. The browser never gets
/// the secret of that API.
pub async fn proxy(
    settings: &Settings,
    path: &str,
    mut request: Request,
) -> Result<Response, Error> {
    let (address, secret) = api(settings)?;
    let stream = timeout(Duration::from_secs(5), TcpStream::connect(address))
        .await
        .map_err(|_| Error::Unavailable("the core does not answer".into()))?
        .map_err(|error| Error::Unavailable(format!("the core does not answer: {error}")))?;
    let failed =
        |error: hyper::Error| Error::Unavailable(format!("the core does not answer: {error}"));
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake::<_, Body>(TokioIo::new(stream))
            .await
            .map_err(failed)?;
    tokio::spawn(connection.with_upgrades());

    let query = request
        .uri()
        .query()
        .map_or(String::new(), |query| format!("?{query}"));
    let browser = hyper::upgrade::on(&mut request);
    let (mut parts, body) = request.into_parts();
    parts.uri = format!("{path}{query}")
        .parse()
        .map_err(|_| Error::BadRequest("invalid path".into()))?;
    let websocket = parts.headers.contains_key(header::UPGRADE);
    for name in [
        header::COOKIE,
        header::ORIGIN,
        header::REFERER,
        header::AUTHORIZATION,
    ] {
        parts.headers.remove(name);
    }
    if !websocket {
        parts.headers.remove(header::CONNECTION);
    }
    let value = |text: String| {
        HeaderValue::from_str(&text)
            .map_err(|_| Error::Unavailable("api.secret does not fit in a header".into()))
    };
    parts
        .headers
        .insert(header::HOST, value(address.to_string())?);
    if let Some(secret) = secret {
        let mut bearer = value(format!("Bearer {secret}"))?;
        bearer.set_sensitive(true);
        parts.headers.insert(header::AUTHORIZATION, bearer);
    }

    let mut response = sender
        .send_request(Request::from_parts(parts, body))
        .await
        .map_err(failed)?;
    match response.status() {
        StatusCode::UNAUTHORIZED => {
            // For the browser this would mean its own session.
            return Err(Error::Unavailable(
                "the core runs with another api.secret; restart it".into(),
            ));
        }
        StatusCode::SWITCHING_PROTOCOLS => {
            let core = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                if let (Ok(browser), Ok(core)) = tokio::join!(browser, core) {
                    let (mut browser, mut core) = (TokioIo::new(browser), TokioIo::new(core));
                    let _ = tokio::io::copy_bidirectional(&mut browser, &mut core).await;
                }
            });
        }
        _ => {
            response.headers_mut().remove(header::CONNECTION);
        }
    }
    Ok(response.map(Body::new).into_response())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_journal_entries() {
        let colored =
            "\x1b[2m2026-12-31T06:58:54.1Z\x1b[0m \x1b[33m WARN\x1b[0m \x1b[2mcalibox\x1b[0m: slow";
        let bytes: Vec<u8> = colored.bytes().collect();
        for (entry, level, text) in [
            (
                json!({ "MESSAGE": bytes, "PRIORITY": "6" }),
                "warning",
                "calibox: slow",
            ),
            (
                json!({ "MESSAGE": "Error: Address in use", "PRIORITY": "6" }),
                "error",
                "Error: Address in use",
            ),
            (
                json!({ "MESSAGE": "Failed to start", "PRIORITY": "3" }),
                "error",
                "Failed to start",
            ),
            (
                json!({ "MESSAGE": "Started calibox-core.", "PRIORITY": "6" }),
                "info",
                "Started calibox-core.",
            ),
        ] {
            let line = line(&entry);
            assert_eq!((line.level, line.text.as_str()), (level, text));
        }
    }
}
