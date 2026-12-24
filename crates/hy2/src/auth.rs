use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response};
use quinn::Connection;
use subtle::ConstantTimeEq;

use tokio::{
    io::AsyncReadExt,
    sync::{mpsc, watch},
    task::JoinSet,
    time::{sleep, timeout},
};

use crate::{
    Inbound, TIMEOUT,
    brutal::{Policy, RX},
    dispatch::{DispatchConn, ServerBidi, convert_connection_error},
    masquerade::Site,
};

pub type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
pub type Server = h3::server::Connection<DispatchConn, Bytes>;

const SUCCESS: u16 = 233;
const PADDING: &str = "hysteria-padding";
const MAX_HEADERS: u64 = 16 * 1024;

pub fn credential(password: &str) -> Result<HeaderValue> {
    ensure!(
        !password.is_empty() && password.trim() == password && password.len() <= 4096,
        "invalid HY2 password length or surrounding whitespace"
    );
    let mut value = HeaderValue::from_str(password).context("invalid HY2 credential")?;
    value.set_sensitive(true);
    Ok(value)
}

/// An authentication request that is on the wire, its reply not yet read.
pub struct Pending {
    driver: h3::client::Connection<h3_quinn::Connection, Bytes>,
    sender: Sender,
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    brutal: Option<Policy>,
}

/// Sends the request without waiting for the network, so that with 0-RTT it
/// leaves in the first flight. It takes the connection's first bidirectional
/// stream, which is where the server expects it.
pub async fn begin(
    conn: &Connection,
    password: HeaderValue,
    brutal: Option<Policy>,
) -> Result<Pending> {
    let (driver, mut sender) = h3::client::builder()
        .max_field_section_size(MAX_HEADERS)
        .send_grease(false)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let request = Request::post("https://hysteria/auth")
        .header("hysteria-auth", password)
        .header(RX, brutal.map_or(0, |p| p.down))
        .header(PADDING, crate::wire::padding(256, 2048))
        .body(())?;
    let mut stream = sender.send_request(request).await?;
    stream.finish().await?;
    Ok(Pending {
        driver,
        sender,
        stream,
        brutal,
    })
}

impl Pending {
    pub async fn finish(self, conn: &Connection) -> Result<(Sender, bool)> {
        let Self {
            mut driver,
            sender,
            mut stream,
            brutal,
        } = self;
        let response = stream.recv_response().await?;
        ensure!(
            response.status().as_u16() == SUCCESS,
            "HY2 authentication rejected ({})",
            response.status()
        );
        if let Some(policy) = brutal {
            policy.negotiate(conn, response.headers())?;
        }
        let udp = response
            .headers()
            .get("hysteria-udp")
            .is_some_and(|v| v == "true");
        tokio::spawn(async move {
            driver.wait_idle().await;
        });
        Ok((sender, udp))
    }
}

pub async fn client(
    conn: &Connection,
    password: HeaderValue,
    brutal: Option<Policy>,
) -> Result<(Sender, bool)> {
    begin(conn, password, brutal).await?.finish(conn).await
}

/// How many masquerade requests one connection may have in flight.
const MAX_SITE_REQUESTS: usize = 32;
/// How many 0-RTT early streams may wait ahead of `/auth` on one connection.
const MAX_EARLY_PENDING: usize = 64;

pub struct EarlyStream {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    pub prefix: Vec<u8>,
}

enum PeekOutcome {
    Early(EarlyStream),
    Http(Box<ServerBidi<Bytes>>),
}

async fn peek_leading_varint(recv: &mut quinn::RecvStream, prefix: &mut Vec<u8>) -> Option<u64> {
    let first = recv.read_u8().await.ok()?;
    prefix.push(first);
    let width = 1usize << (first >> 6);
    let mut raw = [0u8; 8];
    raw[8 - width] = first & 0x3f;
    for offset in 1..width {
        let byte = recv.read_u8().await.ok()?;
        prefix.push(byte);
        raw[8 - width + offset] = byte;
    }
    Some(u64::from_be_bytes(raw))
}

async fn peek_stream(
    send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    mut authed: watch::Receiver<bool>,
) -> PeekOutcome {
    let mut prefix = Vec::new();
    let deadline = sleep(TIMEOUT);
    tokio::pin!(deadline);
    if *authed.borrow() {
        return PeekOutcome::Early(EarlyStream { send, recv, prefix });
    }
    tokio::select! {
        biased;
        res = authed.changed() => {
            if res.is_ok() && *authed.borrow() {
                PeekOutcome::Early(EarlyStream { send, recv, prefix })
            } else {
                PeekOutcome::Http(Box::new(ServerBidi::new(send, recv, Bytes::from(prefix))))
            }
        }
        _ = &mut deadline => {
            PeekOutcome::Http(Box::new(ServerBidi::new(send, recv, Bytes::from(prefix))))
        }
        frame = peek_leading_varint(&mut recv, &mut prefix) => {
            if frame == Some(u64::from(crate::wire::TCP_REQUEST)) {
                PeekOutcome::Early(EarlyStream { send, recv, prefix })
            } else {
                PeekOutcome::Http(Box::new(ServerBidi::new(send, recv, Bytes::from(prefix))))
            }
        }
    }
}

// Keep the HTTP/3 control streams alive, but give subsequent bidirectional
// streams directly to the HY2 frame reader once authentication succeeds.
// With `enable-zero-rtt`, non-HTTP/3 `0x401` TCP streams arriving before `/auth`
// are held until `/auth` succeeds and handed back to `server` with their prefix.
pub async fn server(
    conn: &Connection,
    config: &Inbound,
    site: &Site,
) -> Result<(Server, bool, usize, Vec<EarlyStream>)> {
    let (h3_bi_tx, h3_bi_rx) = mpsc::channel(MAX_EARLY_PENDING);
    let mut server: Server = h3::server::builder()
        .max_field_section_size(MAX_HEADERS)
        .send_grease(false)
        .build(DispatchConn::new(conn.clone(), h3_bi_rx))
        .await?;
    let mut requests = JoinSet::new();
    let mut peek_tasks = JoinSet::new();
    let mut early_tcp = Vec::new();
    let (authed_tx, authed_rx) = watch::channel(false);
    let mut accept_closed = false;
    let hard_deadline = sleep(TIMEOUT.saturating_mul(3));
    tokio::pin!(hard_deadline);
    loop {
        let resolver = tokio::select! {
            accepted = conn.accept_bi(), if !accept_closed && h3_bi_tx.capacity() > 0 && peek_tasks.len() < MAX_EARLY_PENDING => {
                match accepted {
                    Ok((send, recv)) => {
                        if !config.quic.enable_zero_rtt {
                            let _ = h3_bi_tx.try_send(Ok(ServerBidi::new(send, recv, Bytes::new())));
                        } else {
                            let rx = authed_rx.clone();
                            peek_tasks.spawn(peek_stream(send, recv, rx));
                        }
                    }
                    Err(err) => {
                        accept_closed = true;
                        let _ = h3_bi_tx.try_send(Err(convert_connection_error(err)));
                    }
                }
                continue;
            }
            Some(result) = peek_tasks.join_next(), if !peek_tasks.is_empty() && h3_bi_tx.capacity() > 0 => {
                if let Ok(outcome) = result {
                    match outcome {
                        PeekOutcome::Early(mut stream) => {
                            if early_tcp.len() < MAX_EARLY_PENDING {
                                early_tcp.push(stream);
                            } else {
                                let _ = stream.send.reset(crate::client::PROTOCOL_ERROR.into());
                                let _ = stream.recv.stop(crate::client::PROTOCOL_ERROR.into());
                            }
                        }
                        PeekOutcome::Http(bidi) => {
                            let _ = h3_bi_tx.try_send(Ok(*bidi));
                        }
                    }
                }
                continue;
            }
            resolver = server.accept(), if requests.len() < MAX_SITE_REQUESTS => resolver?,
            Some(_) = requests.join_next(), if !requests.is_empty() => {
                hard_deadline
                    .as_mut()
                    .reset(tokio::time::Instant::now() + TIMEOUT.saturating_mul(3));
                continue;
            }
            _ = sleep(TIMEOUT), if requests.is_empty() => {
                anyhow::bail!("no HY2 authentication")
            }
            _ = &mut hard_deadline, if requests.is_empty() => {
                anyhow::bail!("HY2 authentication deadline exceeded")
            }
        };
        let Some(resolver) = resolver else { break };
        let (request, mut stream) = match timeout(TIMEOUT, resolver.resolve_request()).await {
            Ok(Ok(request)) => request,
            Ok(Err(error)) => {
                tracing::debug!(%error, "malformed HTTP/3 request");
                continue;
            }
            Err(_) => anyhow::bail!("HTTP/3 request timeout"),
        };
        let mut account = None;
        if request.method() == Method::POST
            && request.uri().host() == Some("hysteria")
            && request.uri().path() == "/auth"
            && let Some(value) = request.headers().get("hysteria-auth")
        {
            for (index, password) in config.passwords().enumerate() {
                if bool::from(value.as_bytes().ct_eq(password.as_bytes())) {
                    account = Some(index);
                }
            }
        }
        let Some(user) = account else {
            match site {
                Site::File(dir) => {
                    requests.spawn(crate::masquerade::serve_file(dir.clone(), request, stream));
                }
                Site::Proxy(origin) => {
                    let peer = conn.remote_address().ip();
                    requests.spawn(crate::masquerade::proxy(
                        origin.clone(),
                        request,
                        stream,
                        peer,
                    ));
                }
                Site::Fixed(fixed) => {
                    let (response, body) = fixed.response()?;
                    stream.send_response(response).await?;
                    if !body.is_empty() {
                        stream.send_data(body).await?;
                    }
                    stream.finish().await?;
                }
            }
            continue;
        };
        // With 0.5-RTT the peer's parameters are only known by now.
        let udp = config.udp && conn.max_datagram_size().is_some();
        let rx = if let Some(policy) = config.quic.brutal()? {
            policy.negotiate(conn, request.headers())?;
            HeaderValue::from(policy.down)
        } else {
            HeaderValue::from_static("auto")
        };
        let response = Response::builder()
            .status(SUCCESS)
            .header("hysteria-udp", if udp { "true" } else { "false" })
            .header(RX, rx)
            .header(PADDING, crate::wire::padding(256, 2048))
            .body(())?;
        stream.send_response(response).await?;
        stream.finish().await?;
        let _ = authed_tx.send(true);
        while let Some(res) = peek_tasks.join_next().await {
            if let Ok(PeekOutcome::Early(mut early)) = res {
                if early_tcp.len() < MAX_EARLY_PENDING {
                    early_tcp.push(early);
                } else {
                    let _ = early.send.reset(crate::client::PROTOCOL_ERROR.into());
                    let _ = early.recv.stop(crate::client::PROTOCOL_ERROR.into());
                }
            }
        }
        return Ok((server, udp, user, early_tcp));
    }
    anyhow::bail!("HTTP/3 closed before HY2 authentication")
}
