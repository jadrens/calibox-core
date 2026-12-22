use crate::{guard, hello};
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::timeout,
};

const MAX_PROBE_SERVER_HELLO: usize = 16384 + 5;
const SERVER_FLIGHT1_IDLE: Duration = Duration::from_millis(15);
const SERVER_FLIGHT1_BUDGET: Duration = Duration::from_millis(30);

pub(crate) async fn read_probe_server_hello(
    input: &mut (impl AsyncRead + Unpin),
    max_wait: Duration,
) -> (Vec<u8>, guard::Kind) {
    let mut response = Vec::new();
    let mut buf = vec![0u8; MAX_PROBE_SERVER_HELLO];
    let kind = timeout(max_wait, async {
        loop {
            let kind = guard::classify(&response);
            if kind != guard::Kind::Incomplete || response.len() >= MAX_PROBE_SERVER_HELLO {
                return kind;
            }
            let remain = MAX_PROBE_SERVER_HELLO - response.len();
            match input.read(&mut buf[..remain]).await {
                Ok(n) if n > 0 => response.extend_from_slice(&buf[..n]),
                _ => return guard::Kind::Incomplete,
            }
        }
    })
    .await
    .unwrap_or(guard::Kind::Incomplete);
    (response, kind)
}

pub(crate) fn server_flight1_complete(data: &[u8]) -> bool {
    let mut off = 0usize;
    let mut seen_encrypted = false;
    while off < data.len() {
        if data.len() - off < 5 {
            return false;
        }
        let ct = data[off];
        let major = data[off + 1];
        let minor = data[off + 2];
        let len = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        if !matches!(ct, 20..=23) || major != 3 || minor > 4 || !(1..=16640).contains(&len) {
            return true;
        }
        if off + 5 + len > data.len() {
            return false;
        }
        off += 5 + len;
        if ct == 23 {
            seen_encrypted = true;
        }
    }
    seen_encrypted
}

pub(crate) async fn finish_server_flight1(
    input: &mut (impl AsyncRead + Unpin),
    response: &mut Vec<u8>,
) {
    let deadline = Instant::now() + SERVER_FLIGHT1_BUDGET;
    let mut buf = vec![0u8; MAX_PROBE_SERVER_HELLO];
    while !server_flight1_complete(response) && response.len() < MAX_PROBE_SERVER_HELLO {
        let wait = SERVER_FLIGHT1_IDLE.min(deadline.saturating_duration_since(Instant::now()));
        if wait.is_zero() {
            break;
        }
        let remain = MAX_PROBE_SERVER_HELLO - response.len();
        match timeout(wait, input.read(&mut buf[..remain])).await {
            Ok(Ok(n)) if n > 0 => response.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
}

pub(crate) struct CachedTemplate {
    pub(crate) records: Vec<bytes::Bytes>,
    pub(crate) expires_at: Instant,
}

#[derive(Default)]
pub(crate) struct TargetTemplateCache {
    pub(crate) entries: Mutex<HashMap<String, CachedTemplate>>,
    pub(crate) refresh: tokio::sync::Mutex<()>,
}

/// Splice history shared by all flows of one outbound.
pub(crate) struct Guards {
    /// Origins that answered without TLS 1.3.
    pub(crate) legacy: guard::Cache,
    /// Origins that stayed silent or broke right after the ServerHello.
    pub(crate) skip: guard::Cache,
    pub(crate) breaker: guard::Breaker,
}

impl Default for Guards {
    fn default() -> Self {
        Self {
            legacy: guard::Cache::new(Duration::from_secs(600), Duration::from_secs(600)),
            skip: guard::Cache::new(Duration::from_secs(30), Duration::from_secs(600)),
            breaker: guard::Breaker::default(),
        }
    }
}

pub(crate) async fn record(input: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut buf = vec![0; 5];
    input.read_exact(&mut buf).await?;
    let n = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    ensure!(
        buf[0] == 22 && buf[1] == 3 && (1..=4).contains(&buf[2]) && (1..=16384).contains(&n),
        "expected TLS handshake"
    );
    buf.resize(5 + n, 0);
    input.read_exact(&mut buf[5..]).await?;
    Ok(buf)
}

// A ServerHello may span several records. Forward the original bytes only after
// confirming the negotiated version.
pub(crate) async fn server_hello(input: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut records = Vec::new();
    let mut handshake = Vec::new();
    loop {
        let fragment = record(input).await?;
        ensure!(
            records.len() + fragment.len() <= 16389,
            "oversized ServerHello"
        );
        records.extend_from_slice(&fragment);
        handshake.extend_from_slice(&fragment[5..]);
        ensure!(handshake[0] == 2, "expected ServerHello");
        if handshake.len() < 4 {
            continue;
        }
        let size = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        ensure!((38..=16380).contains(&size), "invalid ServerHello size");
        if let Some(body) = handshake.get(4..4 + size) {
            hello::check_server_hello(body)?;
            return Ok(records);
        }
    }
}
