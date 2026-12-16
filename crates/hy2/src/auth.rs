use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response};
use quinn::Connection;
use subtle::ConstantTimeEq;

use tokio::{
    task::JoinSet,
    time::{sleep, timeout},
};

use crate::{
    Inbound, TIMEOUT,
    brutal::{Policy, RX},
    masquerade::Site,
};

pub type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type Server = h3::server::Connection<h3_quinn::Connection, Bytes>;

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

// Keep the HTTP/3 control streams alive, but give subsequent bidirectional
// streams directly to the HY2 frame reader once authentication succeeds.
// Until then the connection is an ordinary HTTP/3 one, closed after
// `TIMEOUT` without a request in flight.
pub async fn server(
    conn: &Connection,
    config: &Inbound,
    site: &Site,
) -> Result<(Server, bool, usize)> {
    let mut server: Server = h3::server::builder()
        .max_field_section_size(MAX_HEADERS)
        .send_grease(false)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let mut requests = JoinSet::new();
    loop {
        let resolver = tokio::select! {
            resolver = server.accept(), if requests.len() < MAX_SITE_REQUESTS => resolver?,
            Some(_) = requests.join_next(), if !requests.is_empty() => continue,
            _ = sleep(TIMEOUT), if requests.is_empty() => {
                anyhow::bail!("no HY2 authentication")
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
        return Ok((server, udp, user));
    }
    anyhow::bail!("HTTP/3 closed before HY2 authentication")
}
