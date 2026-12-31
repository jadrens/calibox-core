//! The HTTP/2 client. What it sends is that of the browser whose headers go with the requests, as
//! in Xray (`common/http2`): the settings, the windows, the priority and the order of the headers.
//! A CDN sees all of this, and an observer on the way sees the sizes of the records.

use super::XBody;
use anyhow::Result;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, header};
use http2::{
    Reason, RecvStream, SendStream,
    client::{Builder, SendRequest},
    frame::{PseudoId, PseudoOrder, StreamDependency},
};
use hyper::body::Body;
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::Instant,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Browser {
    #[default]
    Chromium,
    Firefox,
    Safari,
}

/// Names in the order of the browser. Others go where the empty one is.
const CHROMIUM: &[&str] = &[
    "content-length",
    "pragma",
    "cache-control",
    "",
    "sec-ch-ua-platform",
    "user-agent",
    "sec-ch-ua",
    "dnt",
    "content-type",
    "sec-ch-ua-mobile",
    "accept",
    "origin",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
    "priority",
];
const FIREFOX: &[&str] = &[
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "referer",
    "",
    "content-type",
    "authorization",
    "content-length",
    "origin",
    "cookie",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "priority",
    "pragma",
    "cache-control",
    "te",
];
const SAFARI: &[&str] = &[
    "accept",
    "sec-fetch-site",
    "pragma",
    "",
    "sec-fetch-mode",
    "user-agent",
    "referer",
    "sec-fetch-dest",
    "authorization",
    "cache-control",
    "accept-language",
    "priority",
    "accept-encoding",
    "cookie",
];
const SAFARI_BODY: &[&str] = &[
    "accept",
    "content-type",
    "origin",
    "pragma",
    "",
    "sec-fetch-site",
    "content-length",
    "sec-fetch-mode",
    "user-agent",
    "referer",
    "sec-fetch-dest",
    "authorization",
    "cache-control",
    "accept-language",
    "priority",
    "accept-encoding",
    "cookie",
];

impl Browser {
    /// Whose `User-Agent` this is.
    pub fn of(user_agent: &str) -> Self {
        if user_agent.contains("Firefox/") {
            Self::Firefox
        } else if user_agent.contains("Safari/") && !user_agent.contains("Chrome/") {
            Self::Safari
        } else {
            Self::Chromium
        }
    }

    fn builder(self) -> Builder {
        use PseudoId::{Authority, Method, Path, Scheme};
        let mut b = Builder::new();
        // What Chromium 159, Firefox 162 and Safari 27 send.
        let order = match self {
            Self::Chromium => {
                b.header_table_size(64 << 10)
                    .initial_window_size(6 << 20)
                    .initial_connection_window_size(15 << 20)
                    .max_header_list_size(256 << 10)
                    // The priority of `u=1`, which is that of a fetch().
                    .headers_stream_dependency(StreamDependency::new(0.into(), 219, true));
                [Method, Authority, Scheme, Path]
            }
            Self::Firefox => {
                b.header_table_size(64 << 10)
                    // Firefox starts with 128 KiB and raises the window of each stream to this
                    // after its HEADERS, for which `http2` has nothing.
                    .initial_window_size(12 << 20)
                    .initial_connection_window_size(12 << 20)
                    .max_frame_size(16 << 10)
                    .headers_stream_dependency(StreamDependency::new(0.into(), 21, false))
                    .initial_stream_id(3);
                [Method, Path, Authority, Scheme]
            }
            Self::Safari => {
                b.max_concurrent_streams(100)
                    .initial_window_size(2 << 20)
                    .initial_connection_window_size(10 << 20)
                    .no_rfc7540_priorities(true);
                [Method, Scheme, Authority, Path]
            }
        };
        b.enable_push(false)
            // Until the settings of the server have arrived.
            .initial_max_send_streams(100)
            .headers_pseudo_order(PseudoOrder::builder().extend(order).build());
        b
    }

    /// Most bytes in one DATA frame.
    fn max_data(self) -> usize {
        match self {
            Self::Chromium => (16 << 10) - 9,
            Self::Firefox => 16_000,
            Self::Safari => 16_374,
        }
    }

    fn order(self, headers: HeaderMap, body: bool) -> HeaderMap {
        let order = match self {
            Self::Chromium => CHROMIUM,
            Self::Firefox => FIREFOX,
            Self::Safari if body => SAFARI_BODY,
            Self::Safari => SAFARI,
        };
        let rank = |name: &str| order.iter().position(|n| *n == name);
        let others = rank("").unwrap_or(0);
        let mut fields: Vec<(HeaderName, HeaderValue)> = Vec::with_capacity(headers.len());
        let mut last = None;
        for (name, value) in headers {
            let Some(name) = name.or_else(|| last.clone()) else {
                continue;
            };
            last = Some(name.clone());
            match value.to_str() {
                // A field for each cookie, so that those that stay the same can be compressed.
                Ok(cookies) if name == header::COOKIE => fields.extend(
                    cookies
                        .split("; ")
                        .filter_map(|c| Some((name.clone(), HeaderValue::from_str(c).ok()?))),
                ),
                _ => fields.push((name, value)),
            }
        }
        fields.sort_by(|(a, _), (b, _)| {
            let key = |name: &HeaderName| rank(name.as_str()).unwrap_or(others);
            key(a).cmp(&key(b)).then_with(|| a.as_str().cmp(b.as_str()))
        });
        let mut out = HeaderMap::with_capacity(fields.len());
        for (name, value) in fields {
            out.append(name, value);
        }
        out
    }
}

/// How the client finds out that a connection is dead.
#[derive(Clone, Copy, Debug)]
pub(super) enum KeepAlive {
    Off,
    /// Like Chrome, which is silent on an idle connection: a PING goes with what is sent after
    /// nothing has arrived for a while.
    WhenUsed,
    Every(Duration),
}

const AT_RISK: Duration = Duration::from_secs(10);
const HUNG: Duration = Duration::from_secs(10);

struct Activity {
    start: Instant,
    /// Milliseconds after `start` when something was last read.
    read: AtomicU64,
    at_risk: Notify,
    closed: AtomicBool,
}

impl Activity {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn silence(&self) -> Duration {
        Duration::from_millis(self.now().saturating_sub(self.read.load(Ordering::Relaxed)))
    }

    /// Something is about to be sent.
    fn sending(&self) {
        if self.silence() > AT_RISK {
            self.at_risk.notify_one();
        }
    }
}

/// Notes when something is read.
struct Tracked<S> {
    inner: S,
    activity: Arc<Activity>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        self.activity
            .read
            .store(self.activity.now(), Ordering::Relaxed);
        Poll::Ready(result)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Returns once the server no longer answers.
async fn watch(mut pings: http2::PingPong, activity: Arc<Activity>, keep_alive: KeepAlive) {
    loop {
        match keep_alive {
            KeepAlive::Off => std::future::pending().await,
            KeepAlive::WhenUsed => activity.at_risk.notified().await,
            KeepAlive::Every(period) => {
                let silence = activity.silence();
                if silence < period {
                    tokio::time::sleep(period - silence).await;
                    continue;
                }
            }
        }
        let mut pong = std::pin::pin!(pings.ping(http2::Ping::opaque()));
        loop {
            let before = activity.read.load(Ordering::Relaxed);
            match tokio::time::timeout(HUNG, &mut pong).await {
                Ok(Ok(_)) => break,
                // The connection has ended, which it tells by itself.
                Ok(Err(_)) => std::future::pending().await,
                Err(_) if activity.read.load(Ordering::Relaxed) == before => return,
                Err(_) => {}
            }
        }
    }
}

/// A connection, which its clones share.
#[derive(Clone)]
pub(super) struct Connection {
    requests: SendRequest<Bytes>,
    activity: Arc<Activity>,
    browser: Browser,
}

impl Connection {
    pub async fn new<S>(stream: S, browser: Browser, keep_alive: KeepAlive) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let activity = Arc::new(Activity {
            start: Instant::now(),
            read: AtomicU64::new(0),
            at_risk: Notify::new(),
            closed: AtomicBool::new(false),
        });
        let io = Tracked {
            inner: stream,
            activity: activity.clone(),
        };
        let (requests, mut connection) = browser.builder().handshake::<_, Bytes>(io).await?;
        let pings = connection.ping_pong();
        let watched = activity.clone();
        tokio::spawn(async move {
            let watch = async {
                match pings {
                    Some(pings) => watch(pings, watched.clone(), keep_alive).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                result = connection => {
                    if let Err(error) = result {
                        tracing::debug!(%error, "xhttp h2 connection ended");
                    }
                }
                () = watch => tracing::debug!("xhttp h2 server no longer answers"),
            }
            watched.closed.store(true, Ordering::Relaxed);
        });
        Ok(Self {
            requests,
            activity,
            browser,
        })
    }

    pub fn is_closed(&self) -> bool {
        self.activity.closed.load(Ordering::Relaxed)
    }

    pub async fn send(
        &self,
        request: Request<XBody>,
    ) -> Result<Response<RecvStream>, http2::Error> {
        let (mut head, body) = request.into_parts();
        let len = match &body {
            XBody::Full(Some(data)) => Some(data.len()),
            XBody::Empty | XBody::Full(None) => (head.method != http::Method::GET).then_some(0),
            XBody::Pipe(_) => None,
        };
        if let Some(len) = len {
            head.headers.insert(header::CONTENT_LENGTH, len.into());
        }
        if self.browser == Browser::Firefox {
            head.headers
                .insert(header::TE, HeaderValue::from_static("trailers"));
        }
        let empty = body.is_end_stream();
        head.headers = self.browser.order(head.headers, !empty);
        let mut requests = self.requests.clone().ready().await?;
        self.activity.sending();
        let (response, stream) = requests.send_request(Request::from_parts(head, ()), empty)?;
        if !empty {
            let (activity, max) = (self.activity.clone(), self.browser.max_data());
            tokio::spawn(async move {
                if let Err(error) = upload(stream, body, max, &activity).await {
                    tracing::debug!(%error, "xhttp h2 upload ended");
                }
            });
        }
        response.await
    }
}

/// Sends `body` as the server makes room for it.
async fn upload(
    mut stream: SendStream<Bytes>,
    mut body: XBody,
    max: usize,
    activity: &Activity,
) -> Result<(), http2::Error> {
    loop {
        // The server may answer without wanting the rest.
        let data = poll_fn(|cx| {
            if stream.poll_reset(cx)?.is_ready() {
                return Poll::Ready(Ok::<_, http2::Error>(None));
            }
            let data = ready!(Pin::new(&mut body).poll_frame(cx));
            Poll::Ready(Ok(Some(
                data.and_then(Result::ok).and_then(|f| f.into_data().ok()),
            )))
        })
        .await?;
        let mut data = match data {
            None => return Ok(()),
            Some(None) => return stream.send_data(Bytes::new(), true),
            Some(Some(data)) => data,
        };
        activity.sending();
        let last = body.is_end_stream();
        if data.is_empty() && last {
            return stream.send_data(data, true);
        }
        while !data.is_empty() {
            stream.reserve_capacity(data.len());
            while stream.capacity() == 0 {
                match poll_fn(|cx| stream.poll_capacity(cx)).await {
                    Some(result) => result?,
                    None => return Ok(()),
                };
            }
            let piece = data.split_to(stream.capacity().min(max).min(data.len()));
            stream.send_data(piece, last && data.is_empty())?;
        }
        if last {
            return Ok(());
        }
    }
}

/// The next part of a response.
pub(super) fn poll_data(
    body: &mut RecvStream,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<Bytes, http2::Error>>> {
    match ready!(body.poll_data(cx)) {
        Some(Ok(data)) => {
            let _ = body.flow_control().release_capacity(data.len());
            Poll::Ready(Some(Ok(data)))
        }
        // The server needs nothing more, which is no error.
        Some(Err(error)) if matches!(error.reason(), Some(Reason::NO_ERROR | Reason::CANCEL)) => {
            Poll::Ready(None)
        }
        other => Poll::Ready(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::ensure;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    async fn frame(io: &mut DuplexStream) -> Result<(u8, u8, u32, Vec<u8>)> {
        let mut head = [0; 9];
        io.read_exact(&mut head).await?;
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let mut payload = vec![0; len as usize];
        io.read_exact(&mut payload).await?;
        let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
        Ok((head[3], head[4], id, payload))
    }

    fn get() -> Request<XBody> {
        let mut request = Request::new(XBody::Empty);
        *request.uri_mut() = "https://example.com/x".parse().unwrap();
        request
    }

    async fn connect(
        browser: Browser,
        keep_alive: KeepAlive,
    ) -> Result<(Connection, DuplexStream)> {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let connection = Connection::new(client, browser, keep_alive).await?;
        let mut preface = [0; 24];
        server.read_exact(&mut preface).await?;
        ensure!(&preface == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        Ok((connection, server))
    }

    /// Compared with what Xray 26.12.31 has for these browsers.
    #[tokio::test]
    async fn connections_start_like_those_of_the_browser() -> Result<()> {
        type Case = (
            Browser,
            &'static [(u16, u32)],
            u32,
            u32,
            Option<[u8; 5]>,
            [u8; 4],
        );
        // The first byte of each pseudo-header: a name from the static table.
        let (method, scheme, authority, path) = (0x82, 0x87, 0x41, 0x04);
        let cases: [Case; 3] = [
            (
                Browser::Chromium,
                &[(1, 65536), (2, 0), (4, 6291456), (6, 262144)],
                15663105,
                1,
                Some([0x80, 0, 0, 0, 219]),
                [method, authority, scheme, path],
            ),
            (
                Browser::Firefox,
                &[(1, 65536), (2, 0), (4, 12582912), (5, 16384)],
                12517377,
                3,
                Some([0, 0, 0, 0, 21]),
                [method, path, authority, scheme],
            ),
            (
                Browser::Safari,
                &[(2, 0), (3, 100), (4, 2097152), (9, 1)],
                10420225,
                1,
                None,
                [method, scheme, authority, path],
            ),
        ];
        for (browser, settings, window, id, priority, pseudo) in cases {
            let (connection, mut server) = connect(browser, KeepAlive::Off).await?;
            tokio::spawn(async move { connection.send(get()).await.map(|_| ()) });
            let (kind, _, _, payload) = frame(&mut server).await?;
            assert_eq!(kind, 4);
            let sent: Vec<(u16, u32)> = payload
                .chunks(6)
                .map(|s| {
                    (
                        u16::from_be_bytes([s[0], s[1]]),
                        u32::from_be_bytes([s[2], s[3], s[4], s[5]]),
                    )
                })
                .collect();
            assert_eq!(sent, settings, "{browser:?}");
            let (kind, _, stream, payload) = frame(&mut server).await?;
            assert_eq!((kind, stream), (8, 0), "{browser:?}");
            assert_eq!(payload, window.to_be_bytes(), "{browser:?}");
            let (kind, flags, stream, mut block) = frame(&mut server).await?;
            assert_eq!((kind, stream), (1, id), "{browser:?}");
            // END_STREAM and END_HEADERS, and PRIORITY if there is one.
            assert_eq!(flags, 0x05 | (u8::from(priority.is_some()) << 5));
            if let Some(priority) = priority {
                assert_eq!(block[..5], priority, "{browser:?}");
                block.drain(..5);
            }
            let mut found = Vec::new();
            let mut rest = &block[..];
            while found.len() < 4 {
                found.push(rest[0]);
                rest = match rest[0] & 0x80 {
                    0 => &rest[2 + usize::from(rest[1] & 0x7f)..],
                    _ => &rest[1..],
                };
            }
            assert_eq!(found, pseudo, "{browser:?}");
        }
        Ok(())
    }

    #[test]
    fn headers_are_in_the_order_of_the_browser() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-custom", "1"),
            ("priority", "u=1, i"),
            ("accept", "*/*"),
            ("cookie", "a=1; b=2"),
            ("user-agent", "x"),
            ("content-length", "3"),
            ("pragma", "no-cache"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        let names = |browser: Browser, body| -> Vec<String> {
            browser
                .order(headers.clone(), body)
                .iter()
                .map(|(name, value)| match name.as_str() {
                    "cookie" => value.to_str().unwrap().to_owned(),
                    name => name.to_owned(),
                })
                .collect()
        };
        let (len, agent) = ("content-length", "user-agent");
        assert_eq!(
            names(Browser::Chromium, true),
            [
                len, "pragma", "x-custom", agent, "accept", "a=1", "b=2", "priority"
            ]
        );
        assert_eq!(
            names(Browser::Firefox, true),
            [
                agent, "accept", "x-custom", len, "a=1", "b=2", "priority", "pragma"
            ]
        );
        assert_eq!(
            names(Browser::Safari, true),
            [
                "accept", "pragma", "x-custom", len, agent, "priority", "a=1", "b=2"
            ]
        );
    }

    #[test]
    fn the_user_agent_tells_the_browser() {
        for (agent, browser) in [
            (
                "Mozilla/5.0 (X11) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
                Browser::Chromium,
            ),
            (
                "Mozilla/5.0 (X11; rv:162.0) Gecko/20100101 Firefox/162.0",
                Browser::Firefox,
            ),
            (
                "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Safari/605.1.15",
                Browser::Safari,
            ),
            ("curl/8.20.0", Browser::Chromium),
        ] {
            assert_eq!(Browser::of(agent), browser, "{agent}");
        }
    }

    /// Returns the frames until nothing comes for `quiet`, without those of the start.
    async fn frames(server: &mut DuplexStream, quiet: Duration) -> Vec<u8> {
        let mut kinds = Vec::new();
        while let Ok(Ok((kind, ..))) = tokio::time::timeout(quiet, frame(server)).await {
            kinds.push(kind);
        }
        kinds
    }

    #[tokio::test(start_paused = true)]
    async fn pings_go_with_what_is_sent_after_a_silence() -> Result<()> {
        let (settings, ping, headers) = (4, 6, 1);
        let (connection, mut server) = connect(Browser::Chromium, KeepAlive::WhenUsed).await?;
        server
            .write_all(&[0, 0, 0, settings, 0, 0, 0, 0, 0])
            .await?;
        // Nothing in silence, however long.
        let start = frames(&mut server, Duration::from_secs(300)).await;
        assert!(!start.contains(&ping), "{start:?}");
        assert!(!connection.is_closed());

        let used = connection.clone();
        let request = tokio::spawn(async move { used.send(get()).await.map(|_| ()) });
        let sent = frames(&mut server, Duration::from_secs(5)).await;
        assert!(sent.contains(&headers) && sent.contains(&ping), "{sent:?}");
        // The server does not answer.
        tokio::time::sleep(HUNG).await;
        assert!(request.await?.is_err());
        assert!(connection.is_closed());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_keeps_the_connection() -> Result<()> {
        for keep_alive in [
            KeepAlive::WhenUsed,
            KeepAlive::Every(Duration::from_secs(20)),
        ] {
            let (connection, mut server) = connect(Browser::Chromium, keep_alive).await?;
            server.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await?;
            let answers = tokio::spawn(async move {
                let mut pings = 0;
                while let Ok((kind, flags, _, payload)) = frame(&mut server).await {
                    if (kind, flags) == (6, 0) {
                        pings += 1;
                        server.write_all(&[0, 0, 8, 6, 1, 0, 0, 0, 0]).await?;
                        server.write_all(&payload).await?;
                    }
                }
                anyhow::Ok(pings)
            });
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let used = connection.clone();
                tokio::spawn(async move { used.send(get()).await.map(|_| ()) });
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert!(!connection.is_closed(), "{keep_alive:?}");
            // Without anyone who uses it, it ends.
            drop(connection);
            answers.abort();
            assert!(answers.await.is_err());
        }
        Ok(())
    }
}
