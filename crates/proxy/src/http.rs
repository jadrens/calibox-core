use std::{convert::Infallible, net::IpAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use calibox_transport::{Flow, Host, Stream, Target};
use http_body_util::{Either, Empty};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri,
    body::Incoming,
    client::conn::http1 as client,
    header,
    http::uri::{Authority, PathAndQuery},
    server::conn::http1 as server,
    service::service_fn,
    upgrade,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional_with_sizes},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::{Auth, HANDSHAKE, Session};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONNECT_HEADER_BYTES: usize = 64 * 1024;

/// Names a connection for the `IN-MARK` rules. Never sent on.
pub(crate) const MARK: header::HeaderName = header::HeaderName::from_static("x-calibox-mark");
const MAX_MARK_LEN: usize = 128;

type Reply = Response<Either<Empty<Bytes>, Incoming>>;

fn status(code: StatusCode) -> Reply {
    let mut reply = Response::new(Either::Left(Empty::new()));
    *reply.status_mut() = code;
    reply
}

pub(crate) fn credentials(auth: &Auth) -> String {
    STANDARD.encode(format!("{}:{}", auth.username, auth.password))
}

fn authenticated(headers: &HeaderMap, auth: &Auth) -> bool {
    headers
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("basic") && token.trim() == credentials(auth)
        })
}

/// Takes the mark out of the request. One that no rule could match is an error, because the
/// connection would silently go somewhere else.
fn take_mark(headers: &mut HeaderMap) -> Result<Option<Arc<str>>> {
    let mut values = headers.get_all(MARK).iter();
    let mark = match (values.next(), values.next()) {
        (None, _) => return Ok(None),
        (Some(value), None) => value.to_str()?.trim(),
        _ => anyhow::bail!("more than one mark"),
    };
    ensure!(
        !mark.is_empty() && mark.len() <= MAX_MARK_LEN && !mark.contains(['/', ',']),
        "invalid mark"
    );
    let mark = mark.into();
    headers.remove(MARK);
    Ok(Some(mark))
}

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

// Hyper handles framing independently on each side of the proxy.
pub(crate) fn strip_hop_headers(headers: &mut HeaderMap, keep_upgrade: bool) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| name.trim().parse::<header::HeaderName>().ok())
        .collect();
    for name in named {
        if keep_upgrade && name == header::UPGRADE {
            continue;
        }
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
    if keep_upgrade {
        headers.insert(
            header::CONNECTION,
            header::HeaderValue::from_static("upgrade"),
        );
    } else {
        headers.remove(header::UPGRADE);
    }
}

pub(crate) fn destination(authority: &Authority, default: Option<u16>) -> Result<Target> {
    let host = authority.host();
    ensure!(
        !host.is_empty() && !authority.as_str().contains('@'),
        "invalid HTTP authority"
    );
    let port = if authority.as_str() == host {
        default.context("missing CONNECT port")?
    } else {
        authority.port_u16().context("invalid HTTP port")?
    };
    ensure!(port != 0, "invalid HTTP port");
    let host = match host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(address) => IpAddr::V6(address.parse()?).into(),
        None => Host::from(host),
    };
    Ok(Target { host, port })
}

fn target(req: &mut Request<Incoming>) -> Result<(Target, bool)> {
    let uri = req.uri();
    if req.method() == Method::CONNECT {
        ensure!(
            uri.scheme().is_none() && uri.path_and_query().is_none(),
            "expected authority form"
        );
        let target = destination(uri.authority().context("missing CONNECT target")?, None)?;
        return Ok((target, false));
    }
    let authority = if let Some(scheme) = uri.scheme_str() {
        ensure!(scheme.eq_ignore_ascii_case("http"), "expected http URI");
        uri.authority().context("missing authority")?.clone()
    } else {
        ensure!(uri.path().starts_with('/'), "expected origin form");
        req.headers()
            .get(header::HOST)
            .context("missing host")?
            .to_str()?
            .parse()?
    };
    let target = destination(&authority, Some(80))?;
    let path = uri
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    *req.uri_mut() = Uri::builder().path_and_query(path).build()?;
    let keep_upgrade = is_upgrade_request(req.headers());
    strip_hop_headers(req.headers_mut(), keep_upgrade);
    req.headers_mut()
        .insert(header::HOST, authority.as_str().parse()?);
    Ok((target, keep_upgrade))
}

async fn forward(mut req: Request<Incoming>, mut session: Session) -> Result<Reply> {
    session.user = session
        .auth
        .iter()
        .position(|a| authenticated(req.headers(), a));
    if !session.auth.is_empty() && session.user.is_none() {
        let mut reply = status(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        reply.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            header::HeaderValue::from_static("Basic realm=\"calibox-core\""),
        );
        return Ok(reply);
    }
    let Ok(mark) = take_mark(req.headers_mut()) else {
        return Ok(status(StatusCode::BAD_REQUEST));
    };
    session.label = mark;
    let Ok((destination, keep_upgrade)) = target(&mut req) else {
        return Ok(status(StatusCode::BAD_REQUEST));
    };
    let (mut stream, close) = timeout(UPSTREAM_TIMEOUT, session.connect(destination)).await??;
    if req.method() == Method::CONNECT {
        // The upgrade retains any tunnel bytes read alongside the CONNECT headers.
        let pending = upgrade::on(req);
        tokio::spawn(async move {
            close
                .run_until_cancelled(async move {
                    if let Ok(client) = pending.await
                        && let Err(error) = copy_bidirectional_with_sizes(
                            &mut TokioIo::new(client),
                            &mut stream,
                            65536,
                            65536,
                        )
                        .await
                    {
                        tracing::debug!(%error, "HTTP tunnel closed");
                    }
                })
                .await;
        });
        return Ok(status(StatusCode::OK));
    }

    let client_upgrade = keep_upgrade.then(|| upgrade::on(&mut req));
    let (mut sender, conn) =
        timeout(UPSTREAM_TIMEOUT, client::handshake(TokioIo::new(stream))).await??;
    let conn_close = close.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = conn_close.cancelled() => {}
            _ = conn.with_upgrades() => {}
        }
    });
    let mut reply = timeout(UPSTREAM_TIMEOUT, sender.send_request(req)).await??;
    let upgraded = keep_upgrade && reply.status() == StatusCode::SWITCHING_PROTOCOLS;
    if upgraded {
        let upstream_upgrade = upgrade::on(&mut reply);
        if let Some(client_upgrade) = client_upgrade {
            tokio::spawn(async move {
                close
                    .run_until_cancelled(async move {
                        if let (Ok(client_io), Ok(upstream_io)) =
                            tokio::join!(client_upgrade, upstream_upgrade)
                            && let Err(error) = copy_bidirectional_with_sizes(
                                &mut TokioIo::new(client_io),
                                &mut TokioIo::new(upstream_io),
                                65536,
                                65536,
                            )
                            .await
                        {
                            tracing::debug!(%error, "HTTP upgrade tunnel closed");
                        }
                    })
                    .await;
            });
        }
    }
    strip_hop_headers(reply.headers_mut(), upgraded);
    Ok(reply.map(Either::Right))
}

pub async fn serve(
    socket: TcpStream,
    acceptor: Option<TlsAcceptor>,
    session: Session,
) -> Result<()> {
    let stream: Stream = match acceptor {
        Some(acceptor) => Box::new(timeout(HANDSHAKE, acceptor.accept(socket)).await??),
        None => Box::new(socket),
    };
    let service = service_fn(move |req| {
        let session = session.clone();
        async move {
            let reply = forward(req, session).await.unwrap_or_else(|error| {
                tracing::debug!(%error, "HTTP upstream failed");
                status(StatusCode::BAD_GATEWAY)
            });
            Ok::<_, Infallible>(reply)
        }
    });
    server::Builder::new()
        .timer(TokioTimer::new())
        .half_close(true)
        .header_read_timeout(HANDSHAKE)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await?;
    Ok(())
}

fn parse_connect_header(buf: &[u8]) -> Result<Option<(u16, usize)>> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let header_end = match resp.parse(buf) {
        Ok(httparse::Status::Partial) => return Ok(None),
        Ok(httparse::Status::Complete(n)) => n,
        Err(err) => anyhow::bail!("malformed HTTP CONNECT response: {err}"),
    };
    ensure!(
        matches!(resp.version, Some(0 | 1)),
        "invalid HTTP CONNECT version"
    );
    let code = resp
        .code
        .filter(|&c| (100..=999).contains(&c))
        .context("invalid HTTP CONNECT status code")?;
    let mut has_te = false;
    let mut content_length: Option<u64> = None;
    for h in resp.headers {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        } else if h.name.eq_ignore_ascii_case("content-length") {
            let trimmed = h.value.trim_ascii();
            let parsed = std::str::from_utf8(trimmed)
                .ok()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .context("invalid HTTP CONNECT Content-Length")?;
            ensure!(
                content_length.is_none_or(|prev| prev == parsed),
                "conflicting HTTP CONNECT Content-Length"
            );
            content_length = Some(parsed);
        }
    }
    if (100..300).contains(&code) {
        ensure!(
            !has_te,
            "HTTP CONNECT {code} response must not carry Transfer-Encoding"
        );
        ensure!(
            content_length.is_none_or(|len| len == 0),
            "HTTP CONNECT {code} response must not carry non-zero Content-Length"
        );
    }
    Ok(Some((code, header_end)))
}

pub(crate) async fn connect_io<S>(
    mut stream: S,
    initial: &[u8],
    basic_auth: Option<&str>,
    flow: &Flow,
) -> Result<(S, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = flow.target.to_string();
    let _: Authority = authority.parse()?;
    ensure!(
        !authority.contains('@') && !flow.target.host.is_empty(),
        "invalid tunnel address"
    );
    let mut req = Vec::with_capacity(96 + authority.len() * 2 + basic_auth.map_or(0, str::len));
    req.extend_from_slice(b"CONNECT ");
    req.extend_from_slice(authority.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(authority.as_bytes());
    if let Some(token) = basic_auth {
        req.extend_from_slice(b"\r\nProxy-Authorization: Basic ");
        req.extend_from_slice(token.as_bytes());
    }
    req.extend_from_slice(b"\r\n\r\n");

    let res = timeout(UPSTREAM_TIMEOUT, async {
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut total_header_bytes = 0usize;
        let mut buf = Vec::with_capacity(initial.len().max(512));
        buf.extend_from_slice(initial);
        let mut scratch = [0u8; 4096];
        loop {
            while let Some((code, header_end)) = parse_connect_header(&buf)? {
                total_header_bytes = total_header_bytes.saturating_add(header_end);
                ensure!(
                    total_header_bytes <= MAX_CONNECT_HEADER_BYTES,
                    "HTTP CONNECT response headers too large"
                );
                buf.drain(..header_end);
                if (100..200).contains(&code) {
                    ensure!(
                        code != 101,
                        "HTTP CONNECT unexpected 101 Switching Protocols"
                    );
                    continue;
                }
                ensure!((200..300).contains(&code), "HTTP CONNECT returned {code}");
                return Ok::<_, anyhow::Error>((stream, buf));
            }
            let used = total_header_bytes.saturating_add(buf.len());
            ensure!(
                used < MAX_CONNECT_HEADER_BYTES,
                "HTTP CONNECT response headers too large"
            );
            let max_read = (MAX_CONNECT_HEADER_BYTES - used).min(scratch.len());
            let n = stream.read(&mut scratch[..max_read]).await?;
            if n == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            buf.extend_from_slice(&scratch[..n]);
        }
    })
    .await;
    req.fill(0);
    res.context("HTTP CONNECT timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_hop_headers_preserves_websocket_upgrade_when_requested() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, "keep-alive, Upgrade".parse().unwrap());
        headers.insert(header::UPGRADE, "websocket".parse().unwrap());
        headers.insert(
            header::PROXY_AUTHORIZATION,
            "Basic dXNlcjpwYXNz".parse().unwrap(),
        );
        headers.insert(
            "sec-websocket-key",
            "dGhlIHNhbXBsZSBub25jZQ==".parse().unwrap(),
        );

        assert!(is_upgrade_request(&headers));

        let mut normal = headers.clone();
        strip_hop_headers(&mut normal, false);
        assert!(!normal.contains_key(header::CONNECTION));
        assert!(!normal.contains_key(header::UPGRADE));
        assert!(!normal.contains_key(header::PROXY_AUTHORIZATION));

        let mut ws = headers;
        strip_hop_headers(&mut ws, true);
        assert_eq!(ws.get(header::CONNECTION).unwrap(), "upgrade");
        assert_eq!(ws.get(header::UPGRADE).unwrap(), "websocket");
        assert_eq!(
            ws.get("sec-websocket-key").unwrap(),
            "dGhlIHNhbXBsZSBub25jZQ=="
        );
        assert!(!ws.contains_key(header::PROXY_AUTHORIZATION));
    }

    #[test]
    fn uppercase_http_scheme_is_accepted() {
        let uri: Uri = "HTTP://example.com:8080/hello".parse().unwrap();
        assert!(
            uri.scheme_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("http"))
        );
        let target = destination(uri.authority().unwrap(), Some(80)).unwrap();
        assert_eq!(target, Target::new("example.com", 8080));
    }

    #[tokio::test]
    async fn connect_io_httparse_validates_1xx_framing_headers_and_early_payload() {
        use calibox_transport::Origin;
        use tokio::io::duplex;

        let flow = Flow::new(
            Target::new("example.com", 443),
            Origin::new("in", "127.0.0.1:12345".parse().unwrap()),
        );

        // 1. 100 Continue + 200 OK with Content-Length: 0 + Basic auth + coalesced early bytes.
        {
            let (c, mut s) = duplex(8192);
            let f = flow.clone();
            let srv = tokio::spawn(async move {
                let mut req = [0u8; 512];
                let n = s.read(&mut req).await.unwrap();
                let text = std::str::from_utf8(&req[..n]).unwrap();
                assert!(
                    text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"),
                    "missing Basic prefix in Proxy-Authorization: {text:?}"
                );
                s.write_all(
                    b"HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\nContent-Length: 0\n\nEARLY",
                )
                .await
                .unwrap();
            });
            let (_c, rem) = connect_io(c, &[], Some("dXNlcjpwYXNz"), &f).await.unwrap();
            assert_eq!(rem, b"EARLY");
            srv.await.unwrap();
        }

        // 2. Pre-read initial bytes from upstream are parsed as response, never written back.
        {
            let (c, mut s) = duplex(8192);
            let f = flow.clone();
            let srv = tokio::spawn(async move {
                let mut req = [0u8; 512];
                let n = s.read(&mut req).await.unwrap();
                let text = std::str::from_utf8(&req[..n]).unwrap();
                assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
                assert!(!text.contains("COALESCED"));
            });
            let (_c, rem) = connect_io(c, b"HTTP/1.1 200 OK\r\n\r\nCOALESCED", None, &f)
                .await
                .unwrap();
            assert_eq!(rem, b"COALESCED");
            srv.await.unwrap();
        }

        // 3. Reject 101, framed 200 bodies, invalid/conflicting Content-Length, malformed headers, bare CR.
        let invalid_cases: &[&[u8]] = &[
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLO",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n folded-first: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nNotAHeaderLine\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nBad-Space : 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-Bare: a\rb\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\r\nSMUGGLED",
        ];
        for &payload in invalid_cases {
            let (c, mut s) = duplex(8192);
            let f = flow.clone();
            let srv = tokio::spawn(async move {
                let mut req = [0u8; 256];
                let _ = s.read(&mut req).await;
                let _ = s.write_all(payload).await;
            });
            assert!(
                connect_io(c, &[], None, &f).await.is_err(),
                "expected rejection for {:?}",
                String::from_utf8_lossy(payload)
            );
            let _ = srv.await;
        }

        // 4. Repeated 100 Continue exceeding 64 KiB cumulative header budget must be rejected.
        {
            let (c, mut s) = duplex(16 * 1024);
            let f = flow.clone();
            let srv = tokio::spawn(async move {
                let mut req = [0u8; 256];
                let _ = s.read(&mut req).await;
                let chunk =
                    b"HTTP/1.1 100 Continue\r\nX-Pad: 0123456789abcdef0123456789abcdef\r\n\r\n";
                for _ in 0..1200 {
                    if s.write_all(chunk).await.is_err() {
                        break;
                    }
                }
            });
            let err = connect_io(c, &[], None, &f).await.unwrap_err();
            assert!(
                err.to_string().contains("too large"),
                "unexpected error for 1xx flood: {err:#}"
            );
            let _ = srv.await;
        }
    }
}
