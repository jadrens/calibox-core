use std::{convert::Infallible, net::Ipv6Addr};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use calibox_transport::{Flow, Stream};
use http_body_util::{Either, Empty};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, body::Incoming,
    client::conn::http1 as client, header, http::uri::Authority, server::conn::http1 as server,
    service::service_fn, upgrade,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{io::copy_bidirectional, net::TcpStream, time::timeout};
use tokio_rustls::TlsAcceptor;

use crate::{Auth, HANDSHAKE, Session};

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

// Hyper handles framing independently on each side of the proxy.
fn strip_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| name.trim().parse::<header::HeaderName>().ok())
        .collect();
    for name in named {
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
        "upgrade",
    ] {
        headers.remove(name);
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

fn target(req: &mut Request<Incoming>) -> Result<(String, u16)> {
    let uri = req.uri();
    if req.method() == Method::CONNECT {
        ensure!(
            uri.scheme().is_none() && uri.path_and_query().is_none(),
            "expected authority form"
        );
        return destination(uri.authority().context("missing CONNECT target")?, None);
    }
    let authority = if let Some(scheme) = uri.scheme_str() {
        ensure!(scheme == "http", "expected http URI");
        uri.authority().context("missing authority")?.clone()
    } else {
        ensure!(uri.path().starts_with('/'), "expected origin form");
        req.headers()
            .get(header::HOST)
            .context("missing host")?
            .to_str()?
            .parse()?
    };
    let addr = destination(&authority, Some(80))?;
    let path = uri.path_and_query().context("missing path")?.clone();
    *req.uri_mut() = Uri::builder().path_and_query(path).build()?;
    strip_hop_headers(req.headers_mut());
    req.headers_mut()
        .insert(header::HOST, authority.as_str().parse()?);
    Ok(addr)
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
    let Ok((host, port)) = target(&mut req) else {
        return Ok(status(StatusCode::BAD_REQUEST));
    };
    let (mut stream, close) = session.connect(host, port).await?;
    if req.method() == Method::CONNECT {
        // The upgrade retains any tunnel bytes read alongside the CONNECT headers.
        let pending = upgrade::on(req);
        tokio::spawn(async move {
            close
                .run_until_cancelled(async move {
                    if let Ok(client) = pending.await
                        && let Err(error) =
                            copy_bidirectional(&mut TokioIo::new(client), &mut stream).await
                    {
                        tracing::debug!(%error, "HTTP tunnel closed");
                    }
                })
                .await;
        });
        return Ok(status(StatusCode::OK));
    }

    let (mut sender, conn) = client::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move { close.run_until_cancelled(conn).await });
    let mut reply = sender.send_request(req).await?;
    strip_hop_headers(reply.headers_mut());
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
    let (mut sender, conn) = client::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(conn.with_upgrades());
    let reply = sender
        .send_request(req.body(Empty::<Bytes>::new())?)
        .await?;
    ensure!(
        reply.status().is_success(),
        "HTTP CONNECT returned {}",
        reply.status()
    );
    Ok(Box::new(TokioIo::new(upgrade::on(reply).await?)))
}
