use std::{convert::Infallible, net::Ipv6Addr, time::Duration};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use calibox_transport::{Flow, Stream};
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
use tokio::{io::copy_bidirectional_with_sizes, net::TcpStream, time::timeout};
use tokio_rustls::TlsAcceptor;

use crate::{Auth, HANDSHAKE, Session};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);

type Reply = Response<Either<Empty<Bytes>, Incoming>>;

fn status(code: StatusCode) -> Reply {
    let mut reply = Response::new(Either::Left(Empty::new()));
    *reply.status_mut() = code;
    reply
}

fn credentials(auth: &Auth) -> String {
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
fn strip_hop_headers(headers: &mut HeaderMap, keep_upgrade: bool) {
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

fn destination(authority: &Authority, default: Option<u16>) -> Result<(String, u16)> {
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
    let host = if let Some(address) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        address.parse::<Ipv6Addr>()?.to_string()
    } else {
        host.to_owned()
    };
    Ok((host, port))
}

fn target(req: &mut Request<Incoming>) -> Result<(String, u16, bool)> {
    let uri = req.uri();
    if req.method() == Method::CONNECT {
        ensure!(
            uri.scheme().is_none() && uri.path_and_query().is_none(),
            "expected authority form"
        );
        let (host, port) = destination(uri.authority().context("missing CONNECT target")?, None)?;
        return Ok((host, port, false));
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
    let (host, port) = destination(&authority, Some(80))?;
    let path = uri
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    *req.uri_mut() = Uri::builder().path_and_query(path).build()?;
    let keep_upgrade = is_upgrade_request(req.headers());
    strip_hop_headers(req.headers_mut(), keep_upgrade);
    req.headers_mut()
        .insert(header::HOST, authority.as_str().parse()?);
    Ok((host, port, keep_upgrade))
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
    let Ok((host, port, keep_upgrade)) = target(&mut req) else {
        return Ok(status(StatusCode::BAD_REQUEST));
    };
    let (mut stream, close) = timeout(UPSTREAM_TIMEOUT, session.connect(host, port)).await??;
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

pub async fn connect(stream: Stream, auth: Option<&Auth>, flow: Flow) -> Result<Stream> {
    let authority = if flow.host.parse::<Ipv6Addr>().is_ok() {
        format!("[{}]:{}", flow.host, flow.port)
    } else {
        format!("{}:{}", flow.host, flow.port)
    };
    let parsed: Authority = authority.parse()?;
    ensure!(
        !authority.contains('@') && !flow.host.is_empty(),
        "invalid tunnel address"
    );
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri(Uri::builder().authority(parsed).build()?)
        .header(header::HOST, authority);
    if let Some(auth) = auth {
        req = req.header(
            header::PROXY_AUTHORIZATION,
            format!("Basic {}", credentials(auth)),
        );
    }
    let (mut sender, conn) =
        timeout(UPSTREAM_TIMEOUT, client::handshake(TokioIo::new(stream))).await??;
    tokio::spawn(conn.with_upgrades());
    let reply = timeout(
        UPSTREAM_TIMEOUT,
        sender.send_request(req.body(Empty::<Bytes>::new())?),
    )
    .await??;
    ensure!(
        reply.status().is_success(),
        "HTTP CONNECT returned {}",
        reply.status()
    );
    Ok(Box::new(TokioIo::new(
        timeout(UPSTREAM_TIMEOUT, upgrade::on(reply)).await??,
    )))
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
        let (host, port) = destination(uri.authority().unwrap(), Some(80)).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 8080);
    }
}
