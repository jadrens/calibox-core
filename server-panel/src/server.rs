//! The HTTP server of the panel.

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpSocket},
    sync::{Mutex, Semaphore, mpsc},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::{
    auth::Sessions,
    core::{self, Action},
    error::Error,
    file,
    settings::{self, Settings},
    tls,
};

include!(concat!(env!("OUT_DIR"), "/ui.rs"));

/// Other sites cannot add a header of their own to a request without permission.
const HEADER: &str = "x-calibox-panel";
const CONNECTIONS: usize = 512;

type App = Arc<Panel>;

pub struct Panel {
    path: PathBuf,
    settings: RwLock<Settings>,
    sessions: Sessions,
    /// Hashing a password takes memory and time on purpose.
    hashing: Semaphore,
    /// One change at a time, of the files and of the service.
    changes: Mutex<()>,
    rebind: mpsc::Sender<Bound>,
}

#[derive(Clone, Copy)]
struct Peer {
    ip: IpAddr,
    tls: bool,
}

pub struct Bound {
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
}

impl Bound {
    /// `current` is where the panel listens now. The new socket may share its port for a moment.
    fn new(
        settings: &Settings,
        path: &std::path::Path,
        current: Option<SocketAddr>,
    ) -> Result<Self> {
        let listen = settings.listen;
        let failed = || format!("cannot listen on {listen}");
        if current.is_none_or(|current| current.port() != listen.port()) {
            // Without SO_REUSEPORT this fails if any other program has the port.
            std::net::TcpListener::bind(listen).with_context(failed)?;
        }
        let socket = if listen.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }?;
        socket.set_reuseaddr(true)?;
        socket.set_reuseport(true)?;
        socket.bind(listen).with_context(failed)?;
        Ok(Self {
            tls: settings
                .tls()
                .then(|| tls::acceptor(settings, path))
                .transpose()?,
            listener: socket.listen(1024)?,
        })
    }
}

pub async fn run(path: PathBuf) -> Result<()> {
    let settings = Settings::load(&path)?;
    let bound = Bound::new(&settings, &path, None)?;
    println!("calibox-panel listens on {}", url(&settings));
    serve(path, settings, bound).await
}

pub fn url(settings: &Settings) -> String {
    let scheme = if settings.tls() { "https" } else { "http" };
    format!("{scheme}://{}/", settings.listen)
}

async fn serve(path: PathBuf, settings: Settings, mut bound: Bound) -> Result<()> {
    let (rebind, mut next) = mpsc::channel(1);
    let app = router(Arc::new(Panel {
        path,
        settings: RwLock::new(settings),
        sessions: Sessions::default(),
        hashing: Semaphore::new(1),
        changes: Mutex::new(()),
        rebind,
    }));
    let slots = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let slot = slots.clone().acquire_owned().await?;
        let accepted = tokio::select! {
            Some(new) = next.recv() => { bound = new; continue; }
            accepted = bound.listener.accept() => accepted,
        };
        let Ok((stream, peer)) = accepted else {
            // Such as too many open files.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let _ = stream.set_nodelay(true);
        let (app, tls) = (app.clone(), bound.tls.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let peer = Peer {
                ip: peer.ip(),
                tls: tls.is_some(),
            };
            match tls {
                Some(tls) => {
                    if let Ok(Ok(stream)) =
                        timeout(Duration::from_secs(10), tls.accept(stream)).await
                    {
                        connection(stream, app, peer).await;
                    }
                }
                None => connection(stream, app, peer).await,
            }
        });
    }
}

async fn connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    app: Router,
    peer: Peer,
) {
    let service = TowerToHyperService::new(app.layer(Extension(peer)));
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(60))
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

fn router(app: App) -> Router {
    let private = Router::new()
        .route("/api/status", get(status))
        .route("/api/service", post(service))
        .route("/api/logs", get(logs))
        .route("/api/config", get(read_config).put(write_config))
        .route("/api/config/check", post(check_config))
        .route("/api/settings", get(read_settings).put(write_settings))
        .route("/core/{*path}", any(core_api))
        .route_layer(middleware::from_fn_with_state(app.clone(), signed_in));
    Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .merge(private)
        .fallback(page)
        .layer(DefaultBodyLimit::max(8 << 20))
        .layer(middleware::from_fn(guard))
        .with_state(app)
}

/// Refuses requests of other sites, and tells the browser how to treat the answers.
async fn guard(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let safe = if headers.contains_key(header::UPGRADE) {
        // A page cannot set headers for a WebSocket.
        same_origin(headers)
    } else {
        matches!(*request.method(), Method::GET | Method::HEAD) || headers.contains_key(HEADER)
    };
    let mut response = if safe {
        next.run(request).await
    } else {
        Error::Forbidden("the request does not come from the panel").into_response()
    };
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; \
             object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

fn same_origin(headers: &HeaderMap) -> bool {
    let text = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let origin = text(header::ORIGIN).and_then(|origin| origin.split_once("://"));
    matches!((origin, text(header::HOST)), (Some((_, origin)), Some(host)) if origin.eq_ignore_ascii_case(host))
}

async fn signed_in(
    State(app): State<App>,
    request: Request,
    next: Next,
) -> Result<Response, Error> {
    if !app.sessions.check(request.headers()) {
        return Err(Error::Unauthorized);
    }
    Ok(next.run(request).await)
}

async fn page(method: Method, uri: Uri) -> Response {
    let name = match uri.path().trim_start_matches('/') {
        "" => "index.html",
        name => name,
    };
    if !matches!(method, Method::GET | Method::HEAD) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some((_, data)) = FILES.iter().find(|(file, _)| *file == name) else {
        if FILES.is_empty() {
            return (
                StatusCode::NOT_FOUND,
                "calibox-panel was built without its pages\n",
            )
                .into_response();
        }
        return StatusCode::NOT_FOUND.into_response();
    };
    let kind = match name.rsplit_once('.').map_or("", |(_, end)| end) {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    };
    // The names of these files change with their content.
    let cache = if name.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, cache)],
        *data,
    )
        .into_response()
}

impl Panel {
    fn settings(&self) -> Settings {
        self.settings.read().unwrap().clone()
    }

    async fn password_matches(&self, from: IpAddr, password: String) -> Result<bool, Error> {
        if !self.sessions.attempt(from) {
            return Err(Error::TooManyRequests);
        }
        let hash = self.settings().password;
        let _one = self.hashing.acquire().await.map_err(internal)?;
        let right = tokio::task::spawn_blocking(move || settings::verify(&hash, &password))
            .await
            .map_err(internal)?;
        if right {
            self.sessions.succeeded(from);
        }
        Ok(right)
    }
}

fn internal(error: impl std::fmt::Display) -> Error {
    Error::Internal(format!("{error:#}"))
}

#[derive(Deserialize)]
struct Login {
    password: String,
}

async fn login(
    State(app): State<App>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    Json(body): Json<Login>,
) -> Result<Response, Error> {
    if !app.password_matches(peer.ip, body.password).await? {
        return Err(Error::Unauthorized);
    }
    let secure = peer.tls
        || headers
            .get("x-forwarded-proto")
            .is_some_and(|v| v == "https");
    let cookie = app.sessions.open(secure);
    Ok(([(header::SET_COOKIE, cookie)], StatusCode::NO_CONTENT).into_response())
}

async fn logout(State(app): State<App>, headers: HeaderMap) -> Response {
    let cookie = app.sessions.close(&headers);
    ([(header::SET_COOKIE, cookie)], StatusCode::NO_CONTENT).into_response()
}

async fn status(State(app): State<App>) -> Json<serde_json::Value> {
    let settings = app.settings();
    let (service, version) = tokio::join!(core::service(&settings), core::version(&settings));
    let (service, error) = match service {
        Ok(service) => (Some(service), None),
        Err(Error::Internal(message)) => (None, Some(message)),
        Err(_) => (None, None),
    };
    Json(json!({
        "panel": env!("CARGO_PKG_VERSION"),
        "core": version,
        "service": service,
        "error": error,
    }))
}

#[derive(Deserialize)]
struct Control {
    action: Action,
}

async fn service(State(app): State<App>, Json(body): Json<Control>) -> Result<StatusCode, Error> {
    finish(async move {
        let _one = app.changes.lock().await;
        core::control(&app.settings(), body.action).await
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Goes on with a change even if the browser disconnects.
async fn finish<T: Send + 'static>(
    change: impl Future<Output = Result<T, Error>> + Send + 'static,
) -> Result<T, Error> {
    tokio::spawn(change).await.map_err(internal)?
}

#[derive(Deserialize)]
struct LogQuery {
    lines: Option<u32>,
    after: Option<String>,
}

async fn logs(
    State(app): State<App>,
    Query(query): Query<LogQuery>,
) -> Result<Json<core::Logs>, Error> {
    core::logs(
        &app.settings(),
        query.lines.unwrap_or(400),
        query.after.as_deref(),
    )
    .await
    .map(Json)
}

async fn read_config(State(app): State<App>) -> Result<Json<file::Snapshot>, Error> {
    file::read(&app.settings().config).map(Json)
}

#[derive(Deserialize)]
struct Content {
    content: String,
}

async fn check_config(
    State(app): State<App>,
    Json(body): Json<Content>,
) -> Result<StatusCode, Error> {
    core::check(&app.settings(), &body.content).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Write {
    content: String,
    revision: String,
    /// Restarts the core. If it does not start, the old file comes back.
    apply: bool,
}

async fn write_config(
    State(app): State<App>,
    Json(body): Json<Write>,
) -> Result<Json<serde_json::Value>, Error> {
    let revision = finish(async move {
        let _one = app.changes.lock().await;
        let settings = app.settings();
        core::check(&settings, &body.content).await?;
        let running = body.apply && core::service(&settings).await?.state == "active";
        let written = file::write(&settings.config, &body.revision, &body.content)?;
        if body.apply && let Err(error) = core::control(&settings, Action::Restart).await {
            let reason = match error {
                Error::Internal(reason) => reason,
                other => format!("{other:?}"),
            };
            if let Err(error) = written.undo() {
                return Err(Error::Internal(format!(
                    "{reason}\nThe old configuration could not be restored: {error:?}"
                )));
            }
            let back = if running { Action::Restart } else { Action::Stop };
            let restored = core::control(&settings, back).await;
            return Err(Error::Internal(match restored {
                Ok(()) => format!("The core did not start, so the old configuration is back.\n{reason}"),
                Err(error) => format!(
                    "The core did not start. The old configuration is back, but does not start either: \
                     {error:?}\n{reason}"
                ),
            }));
        }
        Ok(written.revision)
    })
    .await?;
    Ok(Json(json!({ "revision": revision })))
}

#[derive(Serialize)]
struct Shown {
    listen: SocketAddr,
    tls: bool,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    core: PathBuf,
    config: PathBuf,
    service: String,
}

async fn read_settings(State(app): State<App>) -> Json<Shown> {
    let settings = app.settings();
    Json(Shown {
        listen: settings.listen,
        tls: settings.tls(),
        cert: settings.cert,
        key: settings.key,
        core: settings.core,
        config: settings.config,
        service: settings.service,
    })
}

/// The paths of the core stay out of this: they decide which program runs as root.
#[derive(Deserialize)]
struct Change {
    listen: SocketAddr,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    #[serde(rename = "new-password")]
    new_password: Option<String>,
    /// The present password.
    password: String,
}

async fn write_settings(
    State(app): State<App>,
    Extension(peer): Extension<Peer>,
    Json(change): Json<Change>,
) -> Result<Json<serde_json::Value>, Error> {
    if !app.password_matches(peer.ip, change.password).await? {
        return Err(Error::Forbidden("wrong password"));
    }
    let url = finish(async move {
        let _one = app.changes.lock().await;
        let bad = |error: anyhow::Error| Error::BadRequest(format!("{error:#}"));
        let old = app.settings();
        let mut new = old.clone();
        new.listen = change.listen;
        new.cert = change.cert;
        new.key = change.key;
        let password = change.new_password.filter(|password| !password.is_empty());
        if let Some(password) = &password {
            new.password = settings::hash(password).map_err(bad)?;
        }
        new.validate().map_err(bad)?;
        // Only an address that works is saved, so that nobody locks themselves out.
        let bound = Bound::new(&new, &app.path, Some(old.listen)).map_err(bad)?;
        new.save(&app.path).map_err(internal)?;
        let url = url(&new);
        *app.settings.write().unwrap() = new;
        if password.is_some() {
            app.sessions.close_all();
        }
        app.rebind.send(bound).await.map_err(internal)?;
        Ok(url)
    })
    .await?;
    Ok(Json(json!({ "url": url })))
}

async fn core_api(
    State(app): State<App>,
    Path(path): Path<String>,
    request: Request,
) -> Result<Response, Error> {
    if path == "ui" || path.starts_with("ui/") {
        return Err(Error::Forbidden("the panel has pages of its own"));
    }
    // Keep the path as the browser encoded it.
    let raw = request.uri().path().trim_start_matches("/core").to_owned();
    core::proxy(&app.settings(), &raw, request).await
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
