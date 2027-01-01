//! XHTTP transport (Xray-core `splithttp`): the VLESS byte stream is carried by
//! ordinary HTTP/1.1 or HTTP/2 requests. Field names and defaults follow Xray;
//! YAML keys are the kebab-case form of Xray's camelCase JSON keys.

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use calibox_transport::Stream;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rand::Rng as _;
use serde::{Deserialize, Deserializer};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    convert::Infallible,
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

mod h2;

use h2::{Browser, KeepAlive};

const PIPE_CAP: usize = 256 * 1024;
const DIAL: Duration = Duration::from_secs(15);
const SESSION_TTL: Duration = Duration::from_secs(30);
const H2_UPLOAD_PARALLEL: usize = 8;
/// Sessions that have no download request yet. Anyone who can reach the
/// listener can create them, so they are capped.
const MAX_WAITING_SESSIONS: usize = 512;
/// Out-of-order packet-up payloads buffered across all sessions.
const MAX_PENDING_BYTES: usize = 64 << 20;
/// Ended session ids remembered so that a late upload cannot recreate them.
const MAX_ENDED_SESSIONS: usize = 4096;
/// Request-line and fixed-header allowance when upload data rides in headers.
const HEADER_RESERVE: usize = 1024;

// ---------------------------------------------------------------- config

/// Xray `Int32Range`: an integer, a `"from-to"` string, or `{from, to}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub from: i32,
    pub to: i32,
}

impl Range {
    const fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }

    fn rand(self) -> i32 {
        let (a, b) = if self.from <= self.to {
            (self.from, self.to)
        } else {
            (self.to, self.from)
        };
        if a == b {
            a
        } else {
            rand::thread_rng().gen_range(a..=b)
        }
    }

    fn or(self, default: Range) -> Range {
        if self.to == 0 { default } else { self }
    }
}

impl<'de> Deserialize<'de> for Range {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Int(i32),
            Str(String),
            Map { from: i32, to: i32 },
        }
        let range = match Raw::deserialize(d)? {
            Raw::Int(n) => Range::new(n, n),
            Raw::Map { from, to } => Range::new(from, to),
            Raw::Str(s) => {
                let parse = |v: &str| v.trim().parse::<i32>().map_err(serde::de::Error::custom);
                match s.split_once('-') {
                    Some((a, b)) => Range::new(parse(a)?, parse(b)?),
                    None => {
                        let n = parse(&s)?;
                        Range::new(n, n)
                    }
                }
            }
        };
        if range.from < 0 || range.to < range.from {
            return Err(serde::de::Error::custom("invalid range"));
        }
        Ok(range)
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct XmuxConfig {
    #[serde(default)]
    pub max_concurrency: Range,
    #[serde(default)]
    pub max_connections: Range,
    #[serde(default)]
    pub c_max_reuse_times: Range,
    #[serde(default)]
    pub h_max_request_times: Range,
    #[serde(default)]
    pub h_max_reusable_secs: Range,
    /// Seconds between H2 pings. 0 sends them when Chrome does, negative never.
    #[serde(default)]
    pub h_keep_alive_period: i64,
}

/// Go `http.HTTP2Config` for the server. Durations are seconds. Fields hyper
/// cannot express are accepted and ignored.
#[allow(dead_code)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct H2Params {
    pub max_concurrent_streams: Option<u32>,
    pub max_decoder_header_table_size: Option<u32>,
    pub max_encoder_header_table_size: Option<u32>,
    pub max_read_frame_size: Option<u32>,
    pub max_receive_buffer_per_connection: Option<u32>,
    pub max_receive_buffer_per_stream: Option<u32>,
    pub send_ping_timeout: Option<u64>,
    pub ping_timeout: Option<u64>,
    /// Accepted for parity; hyper has no equivalent.
    pub write_byte_timeout: Option<u64>,
    /// Accepted for parity; rustls never negotiates those suites.
    #[serde(default)]
    pub permit_prohibited_cipher_suites: bool,
}

/// Xray `downloadSettings`: the download GET goes to another address.
#[derive(Deserialize)]
#[serde(
    rename_all = "kebab-case",
    deny_unknown_fields,
    bound(deserialize = "T: Deserialize<'de>")
)]
pub struct DownloadSettings<T> {
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub config: XhttpConfig<T>,
}

/// `transport.config` of `transport.type: xhttp`. `T` is the TLS block type.
#[derive(Deserialize)]
#[serde(
    rename_all = "kebab-case",
    deny_unknown_fields,
    bound(deserialize = "T: Deserialize<'de>")
)]
pub struct XhttpConfig<T> {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub x_padding_bytes: Range,
    #[serde(default)]
    pub x_padding_obfs_mode: bool,
    #[serde(default)]
    pub x_padding_key: String,
    #[serde(default)]
    pub x_padding_header: String,
    #[serde(default)]
    pub x_padding_placement: String,
    #[serde(default)]
    pub x_padding_method: String,
    #[serde(default)]
    pub uplink_http_method: String,
    #[serde(default)]
    pub session_id_placement: String,
    #[serde(default)]
    pub session_id_key: String,
    #[serde(default)]
    pub session_id_table: String,
    #[serde(default)]
    pub session_id_length: Range,
    #[serde(default)]
    pub seq_placement: String,
    #[serde(default)]
    pub seq_key: String,
    #[serde(default)]
    pub uplink_data_placement: String,
    #[serde(default)]
    pub uplink_data_key: String,
    #[serde(default)]
    pub uplink_chunk_size: Range,
    #[serde(default)]
    pub no_grpc_header: bool,
    #[serde(default)]
    pub no_sse_header: bool,
    #[serde(default)]
    pub sc_max_each_post_bytes: Range,
    #[serde(default)]
    pub sc_min_posts_interval_ms: Range,
    #[serde(default)]
    pub sc_max_buffered_posts: i64,
    #[serde(default)]
    pub sc_stream_up_server_secs: Range,
    #[serde(default)]
    pub server_max_header_bytes: i32,
    #[serde(default)]
    pub xmux: XmuxConfig,
    #[serde(default = "none")]
    pub download_settings: Option<Box<DownloadSettings<T>>>,
    #[serde(default)]
    pub h2_params: Option<H2Params>,
    #[serde(default = "none")]
    pub tls: Option<T>,
}

fn none<T>() -> Option<T> {
    None
}

impl<T> Default for XhttpConfig<T> {
    fn default() -> Self {
        Self {
            host: String::new(),
            path: String::new(),
            mode: String::new(),
            headers: BTreeMap::new(),
            x_padding_bytes: Range::default(),
            x_padding_obfs_mode: false,
            x_padding_key: String::new(),
            x_padding_header: String::new(),
            x_padding_placement: String::new(),
            x_padding_method: String::new(),
            uplink_http_method: String::new(),
            session_id_placement: String::new(),
            session_id_key: String::new(),
            session_id_table: String::new(),
            session_id_length: Range::default(),
            seq_placement: String::new(),
            seq_key: String::new(),
            uplink_data_placement: String::new(),
            uplink_data_key: String::new(),
            uplink_chunk_size: Range::default(),
            no_grpc_header: false,
            no_sse_header: false,
            sc_max_each_post_bytes: Range::default(),
            sc_min_posts_interval_ms: Range::default(),
            sc_max_buffered_posts: 0,
            sc_stream_up_server_secs: Range::default(),
            server_max_header_bytes: 0,
            xmux: XmuxConfig::default(),
            download_settings: None,
            h2_params: None,
            tls: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Path,
    Query,
    Header,
    Cookie,
    QueryInHeader,
    Body,
    Auto,
}

fn place(value: &str, default: Place, allowed: &[Place], what: &str) -> Result<Place> {
    let parsed = match value {
        "" => default,
        "path" => Place::Path,
        "query" => Place::Query,
        "header" => Place::Header,
        "cookie" => Place::Cookie,
        "queryInHeader" | "query-in-header" => Place::QueryInHeader,
        "body" => Place::Body,
        "auto" => Place::Auto,
        other => bail!("unsupported xhttp {what}: {other}"),
    };
    ensure!(
        allowed.contains(&parsed),
        "unsupported xhttp {what}: {value}"
    );
    Ok(parsed)
}

const TABLES: &[(&str, &str)] = &[
    ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Alphabet",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Base62",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("HEX", "0123456789ABCDEF"),
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
    ("hex", "0123456789abcdef"),
    ("number", "0123456789"),
];

/// Validated, normalised form of [`XhttpConfig`].
pub struct Settings {
    host: String,
    path: String,
    query: String,
    mode: Mode,
    headers: HeaderMap,
    browser: Browser,
    padding: Range,
    obfs: bool,
    pad_key: String,
    pad_header: HeaderName,
    pad_place: Place,
    tokenish: bool,
    method: Method,
    session_place: Place,
    session_key: String,
    seq_place: Place,
    seq_key: String,
    data_place: Place,
    data_key: String,
    chunk: Range,
    no_grpc: bool,
    no_sse: bool,
    max_post: Range,
    min_interval: Range,
    max_buffered: usize,
    stream_up_secs: Range,
    max_header: usize,
    session_table: Vec<u8>,
    session_len: Range,
    xmux: XmuxConfig,
    h2: H2Params,
}

pub struct Validated<T> {
    pub settings: Settings,
    pub tls: Option<T>,
    pub download: Option<(String, u16, Settings, Option<T>)>,
}

fn header_name(name: &str) -> Result<HeaderName> {
    HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| anyhow!("invalid xhttp header name: {name}"))
}

/// Cookie names and the padding key inside a header are written unescaped, so
/// they must be HTTP tokens without query syntax. Keys placed in the URL
/// query are percent-encoded and need no check.
fn token_key(key: &str, what: &str) -> Result<()> {
    ensure!(
        HeaderName::from_bytes(key.as_bytes()).is_ok() && !key.contains(['&', '%', '+']),
        "invalid xhttp {what}: {key}"
    );
    Ok(())
}

impl<T> XhttpConfig<T> {
    pub fn validate(self) -> Result<Validated<T>> {
        let (settings, tls, download) = self.build()?;
        let download = match download {
            Some(d) => {
                let d = *d;
                ensure!(!d.server.is_empty(), "xhttp download-settings needs server");
                let (s, tls, nested) = d.config.build()?;
                ensure!(nested.is_none(), "xhttp download-settings cannot be nested");
                Some((d.server, d.port, s, tls))
            }
            None => None,
        };
        Ok(Validated {
            settings,
            tls,
            download,
        })
    }

    #[allow(clippy::type_complexity)]
    fn build(self) -> Result<(Settings, Option<T>, Option<Box<DownloadSettings<T>>>)> {
        let c = self;
        let mode = match c.mode.as_str() {
            "" | "auto" => Mode::Auto,
            "packet-up" => Mode::PacketUp,
            "stream-up" => Mode::StreamUp,
            "stream-one" => Mode::StreamOne,
            other => bail!("unsupported xhttp mode: {other}"),
        };
        let mut headers = Vec::new();
        for (k, v) in &c.headers {
            ensure!(
                !k.eq_ignore_ascii_case("host"),
                "xhttp headers can't contain host"
            );
            headers.push((k.clone(), v.clone()));
        }
        default_headers(&mut headers);
        let browser = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map_or(Browser::Chromium, |(_, v)| Browser::of(v));
        let mut map = HeaderMap::new();
        for (k, v) in headers {
            map.append(
                header_name(&k)?,
                HeaderValue::from_str(&v).context("invalid xhttp header value")?,
            );
        }
        ensure!(
            c.x_padding_bytes == Range::default()
                || (c.x_padding_bytes.from > 0 && c.x_padding_bytes.to > 0),
            "xhttp x-padding-bytes cannot be disabled"
        );
        let pad_key = or(c.x_padding_key, "x_padding");
        let pad_header = header_name(&or(c.x_padding_header, "X-Padding"))?;
        let pad_place = place(
            &c.x_padding_placement,
            Place::QueryInHeader,
            &[
                Place::Cookie,
                Place::Header,
                Place::Query,
                Place::QueryInHeader,
            ],
            "x-padding-placement",
        )?;
        if matches!(pad_place, Place::Cookie | Place::QueryInHeader) {
            token_key(&pad_key, "x-padding-key")?;
        }
        let tokenish = match c.x_padding_method.as_str() {
            "" | "repeat-x" => false,
            "tokenish" => true,
            other => bail!("unsupported xhttp x-padding-method: {other}"),
        };
        let data_place = place(
            &c.uplink_data_placement,
            Place::Auto,
            &[Place::Auto, Place::Body, Place::Cookie, Place::Header],
            "uplink-data-placement",
        )?;
        ensure!(
            matches!(data_place, Place::Auto | Place::Body) || mode == Mode::PacketUp,
            "xhttp uplink-data-placement {} is only allowed in packet-up mode",
            c.uplink_data_placement
        );
        let method = if c.uplink_http_method.is_empty() {
            Method::POST
        } else {
            Method::from_bytes(c.uplink_http_method.to_ascii_uppercase().as_bytes())
                .context("invalid xhttp uplink-http-method")?
        };
        ensure!(
            method != Method::GET || mode == Mode::PacketUp,
            "xhttp uplink-http-method can be GET only in packet-up mode"
        );
        let meta = [Place::Path, Place::Cookie, Place::Header, Place::Query];
        let session_place = place(
            &c.session_id_placement,
            Place::Path,
            &meta,
            "session-id-placement",
        )?;
        let seq_place = place(&c.seq_placement, Place::Path, &meta, "seq-placement")?;
        let meta_key =
            |key: String, at: Place, header: &str, other: &str, what: &str| -> Result<String> {
                let key = match at {
                    _ if !key.is_empty() => key,
                    Place::Header => header.to_owned(),
                    Place::Cookie | Place::Query => other.to_owned(),
                    _ => String::new(),
                };
                match at {
                    Place::Header => drop(header_name(&key)?),
                    Place::Cookie => token_key(&key, what)?,
                    _ => {}
                }
                Ok(key)
            };
        let session_key = meta_key(
            c.session_id_key,
            session_place,
            "X-Session",
            "x_session",
            "session-id-key",
        )?;
        let seq_key = meta_key(c.seq_key, seq_place, "X-Seq", "x_seq", "seq-key")?;
        let mut session_table = c.session_id_table.into_bytes();
        if let Some((_, table)) = TABLES
            .iter()
            .find(|(name, _)| name.as_bytes() == session_table)
        {
            session_table = table.as_bytes().to_vec();
        }
        if !session_table.is_empty() {
            ensure!(
                c.session_id_length.from > 0,
                "xhttp session-id-length.from must be greater than 0"
            );
            let mut room = 0f64;
            for len in c.session_id_length.from..=c.session_id_length.to.min(64) {
                room += (session_table.len() as f64).powi(len);
            }
            ensure!(
                room >= (2u64 << 30) as f64,
                "xhttp session-id-table or session-id-length is too small"
            );
            ensure!(
                session_table
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')),
                "xhttp session-id-table must contain only URL-safe ASCII characters"
            );
        }
        let data_key = match data_place {
            _ if !c.uplink_data_key.is_empty() => c.uplink_data_key,
            Place::Cookie => "x_data".to_owned(),
            Place::Body => String::new(),
            _ => "X-Data".to_owned(),
        };
        if matches!(data_place, Place::Auto | Place::Header) {
            header_name(&format!("{data_key}-0"))?;
        }
        if matches!(data_place, Place::Auto | Place::Cookie) {
            token_key(&data_key, "uplink-data-key")?;
        }
        ensure!(
            c.server_max_header_bytes >= 0,
            "invalid negative xhttp server-max-header-bytes"
        );
        ensure!(
            !(c.xmux.max_connections.to > 0 && c.xmux.max_concurrency.to > 0),
            "xhttp xmux max-connections cannot be specified together with max-concurrency"
        );
        let mut xmux = c.xmux;
        if xmux == XmuxConfig::default() {
            xmux.max_connections = Range::new(3, 3);
            xmux.h_max_request_times = Range::new(600, 900);
            xmux.h_max_reusable_secs = Range::new(1800, 3000);
        }
        let mut max_post = c
            .sc_max_each_post_bytes
            .or(Range::new(1_000_000, 1_000_000));
        ensure!(
            max_post.from > 0,
            "xhttp sc-max-each-post-bytes should be bigger than 0"
        );
        let padding = c.x_padding_bytes.or(Range::new(100, 1000));
        let max_header = if c.server_max_header_bytes > 0 {
            c.server_max_header_bytes as usize
        } else {
            8192
        };
        if matches!(data_place, Place::Header | Place::Cookie) {
            // The whole post is base64 inside the request head, which the
            // server caps at `server-max-header-bytes`.
            let room = max_header
                .saturating_sub(HEADER_RESERVE)
                .saturating_sub(padding.to.max(0) as usize);
            let fit = (room / 4 * 3).min(i32::MAX as usize) as i32;
            ensure!(
                fit >= 64,
                "xhttp server-max-header-bytes is too small for uplink-data-placement {}",
                c.uplink_data_placement
            );
            max_post = Range::new(max_post.from.min(fit), max_post.to.min(fit));
        }
        let chunk = if c.uplink_chunk_size.to == 0 {
            match data_place {
                Place::Cookie => Range::new(2 * 1024, 3 * 1024),
                Place::Header => Range::new(3000, 4000),
                _ => max_post,
            }
        } else if c.uplink_chunk_size.from < 64 {
            Range::new(64, c.uplink_chunk_size.to.max(64))
        } else {
            c.uplink_chunk_size
        };
        let (raw_path, query) = match c.path.split_once('?') {
            Some((p, q)) => (p.to_owned(), q.to_owned()),
            None => (c.path, String::new()),
        };
        let mut path = raw_path;
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        if (session_place == Place::Path || seq_place == Place::Path) && !path.ends_with('/') {
            path.push('/');
        }
        let probe = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        probe
            .parse::<http::uri::PathAndQuery>()
            .context("invalid xhttp path")?;
        if !c.host.is_empty() {
            c.host
                .parse::<http::uri::Authority>()
                .context("invalid xhttp host")?;
        }
        Ok((
            Settings {
                host: c.host,
                path,
                query,
                mode,
                headers: map,
                browser,
                padding,
                obfs: c.x_padding_obfs_mode,
                pad_key,
                pad_header,
                pad_place,
                tokenish,
                method,
                session_place,
                session_key,
                seq_place,
                seq_key,
                data_place,
                data_key,
                chunk,
                no_grpc: c.no_grpc_header,
                no_sse: c.no_sse_header,
                max_post,
                min_interval: c.sc_min_posts_interval_ms.or(Range::new(30, 30)),
                max_buffered: if c.sc_max_buffered_posts <= 0 {
                    30
                } else {
                    c.sc_max_buffered_posts as usize
                },
                stream_up_secs: c.sc_stream_up_server_secs.or(Range::new(20, 80)),
                max_header,
                session_table,
                session_len: c.session_id_length,
                xmux,
                h2: c.h2_params.unwrap_or_default(),
            },
            c.tls,
            c.download_settings,
        ))
    }
}

fn or(value: String, default: &str) -> String {
    if value.is_empty() {
        default.to_owned()
    } else {
        value
    }
}

impl Settings {
    fn session_id(&self) -> String {
        let len = self.session_len.rand();
        if self.session_table.is_empty() || len <= 0 {
            return uuid::Builder::from_random_bytes(rand::random())
                .into_uuid()
                .to_string();
        }
        let mut rng = rand::thread_rng();
        (0..len)
            .map(|_| self.session_table[rng.gen_range(0..self.session_table.len())] as char)
            .collect()
    }
}

// ------------------------------------------------- browser-like default headers

fn days_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64 / 86400)
}

/// Chrome and Firefox release every two weeks since September 2026, with a longer pause at the end
/// of the year. 16 days for a version and a week for the rollout never name one that is not out.
fn two_week_version(version: i64, released: i64) -> i64 {
    version + (days_now() - released - 7).max(0) / 16
}

fn chrome_version() -> i64 {
    // 153 came out on 8 September 2026.
    two_week_version(153, 20704)
}

fn greased_ch_ua(major: i64, fork: &str) -> String {
    const GREASE: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
    const VERSION: [&str; 3] = ["8", "99", "24"];
    const SHUFFLE: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let seed = major as usize;
    let brands = [
        format!(
            "\"Not{}A{}Brand\";v=\"{}\"",
            GREASE[seed % GREASE.len()],
            GREASE[(seed + 1) % GREASE.len()],
            VERSION[seed % VERSION.len()]
        ),
        format!("\"Chromium\";v=\"{major}\""),
        format!("\"{fork}\";v=\"{major}\""),
    ];
    let mut out = [const { String::new() }; 3];
    for (i, slot) in SHUFFLE[seed % SHUFFLE.len()].into_iter().enumerate() {
        out[slot] = brands[i].clone();
    }
    out.join(", ")
}

/// Xray `utils.TryDefaultHeadersWith(header, "fetch")`: a missing User-Agent
/// means Chrome; the literal values `chrome`, `firefox`, `safari`, `edge`,
/// `curl` and `golang` select that client's header set.
fn default_headers(headers: &mut Vec<(String, String)>) {
    fn get<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
        h.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn set(h: &mut Vec<(String, String)>, name: &str, value: &str) {
        h.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        h.push((name.to_owned(), value.to_owned()));
    }
    fn set_default(h: &mut Vec<(String, String)>, name: &str, value: &str) {
        if get(h, name).is_none_or(str::is_empty) {
            set(h, name, value);
        }
    }
    let browser = match get(headers, "User-Agent") {
        None => "chrome",
        Some(v @ ("chrome" | "firefox" | "safari" | "edge" | "curl" | "golang")) => v,
        Some(_) => return,
    }
    .to_owned();
    let chrome = chrome_version();
    let chrome_ua = format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{chrome}.0.0.0 Safari/537.36"
    );
    match browser.as_str() {
        "chrome" | "edge" => {
            let (fork, ua) = if browser == "chrome" {
                ("Google Chrome", chrome_ua)
            } else {
                ("Microsoft Edge", format!("{chrome_ua} Edg/{chrome}.0.0.0"))
            };
            set(headers, "Sec-CH-UA", &greased_ch_ua(chrome, fork));
            set(headers, "Sec-CH-UA-Mobile", "?0");
            set(headers, "Sec-CH-UA-Platform", "\"Windows\"");
            set(headers, "DNT", "1");
            set(headers, "User-Agent", &ua);
            set(headers, "Accept-Language", "en-US,en;q=0.9");
        }
        "firefox" => {
            // 155 came out on 1 September 2026.
            let v = two_week_version(155, 20697);
            set(
                headers,
                "User-Agent",
                &format!(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{v}.0) Gecko/20100101 Firefox/{v}.0"
                ),
            );
            set(headers, "Accept-Language", "en-US,en;q=0.9");
        }
        "safari" => {
            // Safari's major version is (release year - 1999); releases land in late September.
            let days = days_now();
            let year = 1970 + (days as f64 / 365.2425) as i64;
            let sep23 = ((year - 1970) as f64 * 365.2425) as i64 + 265;
            let (year, since) = if days < sep23 {
                (year - 1, days - (sep23 - 365))
            } else {
                (year, days - sep23)
            };
            const MINOR: [i64; 25] = [
                0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6,
            ];
            let minor = MINOR[((since.max(0) / 15) as usize).min(24)];
            set(
                headers,
                "User-Agent",
                &format!(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{}.{minor} Safari/605.1.15",
                    year - 1999
                ),
            );
            set(headers, "Accept-Language", "en-US,en;q=0.9");
        }
        "curl" => {
            let minor = (days_now() - 19436 - 60).max(0) / 57;
            set(headers, "User-Agent", &format!("curl/8.{minor}.0"));
            return;
        }
        _ => {
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("User-Agent"));
            return;
        }
    }
    set(headers, "Sec-Fetch-Mode", "cors");
    set(headers, "Sec-Fetch-Dest", "empty");
    set(headers, "Sec-Fetch-Site", "same-origin");
    match browser.as_str() {
        "chrome" | "edge" => set_default(headers, "Priority", "u=1, i"),
        "firefox" => {}
        _ => set_default(headers, "Priority", "u=3, i"),
    }
    set_default(headers, "Cache-Control", "no-cache");
    set_default(headers, "Pragma", "no-cache");
    set_default(headers, "Accept", "*/*");
}

// ------------------------------------------------------- URL / cookie helpers

fn unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 3 <= bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(b) => {
                        out.push(b);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn query_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (unescape(k), unescape(v)),
            None => (unescape(part), String::new()),
        })
        .collect()
}

fn query_get(raw: Option<&str>, key: &str) -> String {
    query_pairs(raw.unwrap_or(""))
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .unwrap_or_default()
}

/// Go `q := u.Query(); q.Set(k, v); u.RawQuery = q.Encode()` (keys sorted).
fn query_set(raw: &mut String, key: &str, value: &str) {
    let mut pairs = query_pairs(raw);
    pairs.retain(|(k, _)| k != key);
    pairs.push((key.to_owned(), value.to_owned()));
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    *raw = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", escape(k), escape(v)))
        .collect::<Vec<_>>()
        .join("&");
}

/// Query part of an absolute or relative URL.
fn url_query(url: &str) -> Option<&str> {
    let url = url.split('#').next().unwrap_or(url);
    url.split_once('?').map(|(_, q)| q)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(value) = value.to_str() else { continue };
        for part in value.split(';') {
            if let Some((k, v)) = part.trim().split_once('=')
                && k == name
            {
                return Some(v.trim_matches('"').to_owned());
            }
        }
    }
    None
}

#[doc(hidden)]
pub fn fuzz_url(s: &str) {
    let _ = unescape(s);
    let _ = query_pairs(s);
    if let Some(query) = url_query(s) {
        query_set(&mut query.to_owned(), "x_pad", "1");
    }
    if let Ok(value) = HeaderValue::from_str(s) {
        let _ = cookie(&HeaderMap::from_iter([(header::COOKIE, value)]), "sid");
    }
}

// ------------------------------------------------------------------ padding

/// HPACK static Huffman code lengths in bits (RFC 7541 appendix B).
const HUFFMAN_BITS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

fn huffman_len(s: &str) -> i64 {
    let bits: u64 = s.bytes().map(|b| HUFFMAN_BITS[b as usize] as u64).sum();
    bits.div_ceil(8) as i64
}

const TOKENISH_TOLERANCE: i64 = 2;

fn padding(tokenish: bool, len: i32) -> String {
    if len <= 0 {
        return String::new();
    }
    let len = len as usize;
    if !tokenish {
        // 'X' has an 8-bit HPACK/QPACK code, so compression keeps the length.
        return "X".repeat(len);
    }
    const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let n = ((len as f64) / 0.8).ceil().max(1.0) as usize;
    let mut out: String = (0..n)
        .map(|_| BASE62[rng.gen_range(0..BASE62.len())] as char)
        .collect();
    let mut adjust = 'X';
    for _ in 0..150 {
        let diff = huffman_len(&out) - len as i64;
        if diff.abs() <= TOKENISH_TOLERANCE {
            break;
        }
        if diff < 0 {
            out.push(adjust);
            adjust = if adjust == 'X' { 'Z' } else { 'X' };
        } else if out.len() <= 1 {
            break;
        } else {
            out.pop();
        }
    }
    out
}

impl Settings {
    fn padding_valid(&self, value: &str) -> bool {
        if value.is_empty() {
            return false;
        }
        let (from, to) = (self.padding.from as i64, self.padding.to as i64);
        if self.tokenish {
            let n = huffman_len(value);
            n >= (from - TOKENISH_TOLERANCE).max(0) && n <= to + TOKENISH_TOLERANCE
        } else {
            let n = value.len() as i64;
            n >= from && n <= to
        }
    }

    /// Xray `ExtractXPaddingFromRequest`.
    fn request_padding(&self, uri: &http::Uri, headers: &HeaderMap) -> String {
        if !self.obfs {
            let referer = header_str(headers, "referer");
            return if referer.is_empty() {
                query_get(uri.query(), "x_padding")
            } else {
                query_get(url_query(referer), "x_padding")
            };
        }
        if let Some(value) = cookie(headers, &self.pad_key)
            && !value.is_empty()
        {
            return value;
        }
        let value = header_str(headers, self.pad_header.as_str());
        if !value.is_empty() {
            return if self.pad_place == Place::Header {
                value.to_owned()
            } else {
                query_get(url_query(value), &self.pad_key)
            };
        }
        query_get(uri.query(), &self.pad_key)
    }
}

// --------------------------------------------------------------------- pipe

struct PipeInner {
    buf: BytesMut,
    cap: usize,
    write_closed: bool,
    read_closed: bool,
    /// Set when the writer was cut off: the reader gets this, not EOF.
    error: Option<&'static str>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

/// Bounded single-reader byte pipe shared by a stream half and an HTTP body.
#[derive(Clone)]
struct Pipe(Arc<Mutex<PipeInner>>);

impl Pipe {
    fn new(cap: usize) -> Self {
        Self(Arc::new(Mutex::new(PipeInner {
            buf: BytesMut::new(),
            cap: cap.max(1),
            write_closed: false,
            read_closed: false,
            error: None,
            reader: None,
            writer: None,
        })))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PipeInner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn poll_write(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let mut p = self.lock();
        if p.read_closed || p.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if p.buf.len() >= p.cap {
            p.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = data.len().min(p.cap - p.buf.len());
        p.buf.extend_from_slice(&data[..n]);
        if let Some(w) = p.reader.take() {
            w.wake();
        }
        Poll::Ready(Ok(n))
    }

    /// `None` is end of stream: the writer closed and everything was read.
    /// An error means the writer was cut off before its end of stream.
    fn poll_take(&self, cx: &mut Context<'_>, max: usize) -> Poll<io::Result<Option<Bytes>>> {
        let mut p = self.lock();
        if !p.buf.is_empty() {
            let n = p.buf.len().min(max.max(1));
            let out = p.buf.split_to(n).freeze();
            if let Some(w) = p.writer.take() {
                w.wake();
            }
            return Poll::Ready(Ok(Some(out)));
        }
        if let Some(error) = p.error {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, error)));
        }
        if p.write_closed || p.read_closed {
            return Poll::Ready(Ok(None));
        }
        p.reader = Some(cx.waker().clone());
        Poll::Pending
    }

    async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let n = poll_fn(|cx| self.poll_write(cx, data)).await?;
            data = &data[n..];
        }
        Ok(())
    }

    async fn take(&self, max: usize) -> Option<Bytes> {
        poll_fn(|cx| self.poll_take(cx, max)).await.ok().flatten()
    }

    /// Ends the write side abnormally. A clean close that came first wins.
    fn fail(&self, error: &'static str) {
        let mut p = self.lock();
        if !p.write_closed {
            p.error = Some(error);
        }
        drop(p);
        self.close(false);
    }

    fn close(&self, read: bool) {
        let mut p = self.lock();
        if read {
            p.read_closed = true;
            p.buf.clear();
        } else {
            p.write_closed = true;
        }
        let wakers = [p.reader.take(), p.writer.take()];
        drop(p);
        wakers.into_iter().flatten().for_each(Waker::wake);
    }

    fn close_write(&self) {
        self.close(false);
    }

    fn close_read(&self) {
        self.close(true);
    }

    fn is_clean_eof(&self) -> bool {
        let p = self.lock();
        p.write_closed && p.error.is_none() && p.buf.is_empty()
    }
}

// --------------------------------------------------------------------- body

type OnBodyDrop = Box<dyn FnOnce(bool) + Send + Sync>;

struct PipeBody {
    pipe: Pipe,
    /// Gets whether the body was sent to its end.
    on_drop: Option<OnBodyDrop>,
}

impl Drop for PipeBody {
    fn drop(&mut self) {
        let clean = self.pipe.is_clean_eof();
        self.pipe.close_read();
        if let Some(f) = self.on_drop.take() {
            f(clean);
        }
    }
}

enum XBody {
    Empty,
    Full(Option<Bytes>),
    Pipe(PipeBody),
}

impl XBody {
    fn pipe(pipe: Pipe) -> Self {
        Self::Pipe(PipeBody {
            pipe,
            on_drop: None,
        })
    }
}

impl Body for XBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            XBody::Empty => Poll::Ready(None),
            XBody::Full(data) => Poll::Ready(data.take().map(|d| Ok(Frame::data(d)))),
            XBody::Pipe(body) => body
                .pipe
                .poll_take(cx, PIPE_CAP)
                .map(|data| data.ok().flatten().map(|d| Ok(Frame::data(d)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            XBody::Empty => true,
            XBody::Full(data) => data.is_none(),
            XBody::Pipe(_) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            XBody::Empty => SizeHint::with_exact(0),
            XBody::Full(data) => SizeHint::with_exact(data.as_ref().map_or(0, |d| d.len() as u64)),
            XBody::Pipe(_) => SizeHint::default(),
        }
    }
}

/// The body of a request or a response, whichever is read.
enum ResponseBody {
    Hyper(Incoming),
    H2(http2::RecvStream),
}

impl ResponseBody {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        loop {
            return Poll::Ready(match self {
                Self::Hyper(body) => match std::task::ready!(Pin::new(body).poll_frame(cx)) {
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => Some(Ok(data)),
                        Err(_) => continue,
                    },
                    Some(Err(error)) => Some(Err(io::Error::other(error))),
                    None => None,
                },
                Self::H2(body) => {
                    std::task::ready!(h2::poll_data(body, cx)).map(|r| r.map_err(io::Error::other))
                }
            });
        }
    }

    /// Reads and forgets it.
    async fn drain(mut self) -> io::Result<()> {
        while let Some(data) = std::future::poll_fn(|cx| self.poll_data(cx)).await {
            data?;
        }
        Ok(())
    }
}

type BodyResult = Result<ResponseBody>;

enum Source {
    /// Response headers have not arrived yet.
    Waiting(tokio::sync::oneshot::Receiver<BodyResult>),
    Body(ResponseBody),
    Pipe(Pipe),
    Done,
}

/// Read half: an HTTP body or a reassembled upload pipe.
struct Reader {
    source: Source,
    buf: Bytes,
}

impl Reader {
    fn new(source: Source) -> Self {
        Self {
            source,
            buf: Bytes::new(),
        }
    }

    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(out.remaining());
                out.put_slice(&self.buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match &mut self.source {
                Source::Waiting(rx) => match std::task::ready!(Pin::new(rx).poll(cx)) {
                    Ok(Ok(body)) => self.source = Source::Body(body),
                    Ok(Err(error)) => {
                        self.source = Source::Done;
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    Err(_) => {
                        self.source = Source::Done;
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                },
                Source::Body(body) => match std::task::ready!(body.poll_data(cx)) {
                    Some(Ok(data)) => self.buf = data,
                    Some(Err(error)) => {
                        self.source = Source::Done;
                        return Poll::Ready(Err(error));
                    }
                    None => self.source = Source::Done,
                },
                Source::Pipe(pipe) => match std::task::ready!(pipe.poll_take(cx, usize::MAX)) {
                    Ok(Some(data)) => self.buf = data,
                    Ok(None) => self.source = Source::Done,
                    Err(error) => {
                        self.source = Source::Done;
                        return Poll::Ready(Err(error));
                    }
                },
                Source::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// One XHTTP connection as a byte stream.
struct XStream {
    reader: Reader,
    writer: Pipe,
    /// Dropped with the stream: XMUX running counters, session cleanup.
    _guard: Option<Box<dyn Send + Sync>>,
}

impl AsyncRead for XStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.reader.poll_read(cx, buf)
    }
}

impl AsyncWrite for XStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.writer.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.close_write();
        Poll::Ready(Ok(()))
    }
}

impl Drop for XStream {
    fn drop(&mut self) {
        self.writer.close_write();
        if let Source::Pipe(pipe) = &self.reader.source {
            pipe.close_read();
        }
    }
}

// ------------------------------------------------------------------- client

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Opens the raw connection to `server:port` (TCP or dialer-proxy).
pub trait Dial: Send + Sync + 'static {
    fn dial(&self, server: String, port: u16) -> BoxFuture<Result<Stream>>;
}

/// Wraps a raw connection in TLS.
pub type TlsWrap = Arc<dyn Fn(Stream) -> BoxFuture<Result<Stream>> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpVersion {
    H1,
    H2,
}

impl HttpVersion {
    /// Xray `decideHTTPVersion`: no TLS is HTTP/1.1, TLS is HTTP/2 unless the
    /// only ALPN is `http/1.1`.
    pub fn decide(tls: bool, alpn: Option<&[String]>) -> Result<Self> {
        if !tls {
            return Ok(Self::H1);
        }
        match alpn {
            Some([only]) if only == "http/1.1" => Ok(Self::H1),
            Some([only]) if only == "h3" => bail!("xhttp over HTTP/3 is not supported yet"),
            _ => Ok(Self::H2),
        }
    }
}

impl HttpVersion {
    /// Fails when TLS negotiated an ALPN protocol that this version cannot
    /// speak. No ALPN at all is left to the HTTP handshake.
    pub fn check_alpn(self, negotiated: Option<&[u8]>) -> Result<()> {
        let wanted: &[u8] = match self {
            Self::H1 => b"http/1.1",
            Self::H2 => b"h2",
        };
        if let Some(got) = negotiated {
            ensure!(
                got == wanted,
                "xhttp server negotiated ALPN {} but {} is required; fix the outbound tls alpn",
                String::from_utf8_lossy(got),
                String::from_utf8_lossy(wanted)
            );
        }
        Ok(())
    }
}

struct Target {
    server: String,
    port: u16,
    settings: Settings,
    tls: Option<TlsWrap>,
    http: HttpVersion,
    /// `Host` / `:authority`: host > TLS server name > server address.
    authority: String,
}

impl Target {
    async fn connect(&self, dial: &dyn Dial) -> Result<Stream> {
        let fut = async {
            let stream = dial.dial(self.server.clone(), self.port).await?;
            match &self.tls {
                Some(tls) => tls(stream).await,
                None => Ok(stream),
            }
        };
        tokio::time::timeout(DIAL, fut)
            .await
            .context("xhttp connect timed out")?
    }

    fn scheme(&self) -> &'static str {
        if self.tls.is_some() { "https" } else { "http" }
    }
}

/// A request that can be rebuilt for a retry.
struct Built {
    method: Method,
    uri: String,
    headers: HeaderMap,
    data: Option<Bytes>,
}

impl Built {
    fn request(&self, body: XBody) -> Result<Request<XBody>> {
        let mut request = Request::new(body);
        *request.method_mut() = self.method.clone();
        *request.uri_mut() = self.uri.parse().context("invalid xhttp request URI")?;
        *request.headers_mut() = self.headers.clone();
        Ok(request)
    }

    fn packet(&self) -> Result<Request<XBody>> {
        self.request(match &self.data {
            Some(data) => XBody::Full(Some(data.clone())),
            None => XBody::Empty,
        })
    }
}

fn append_path(path: &mut String, value: &str) {
    if !path.ends_with('/') {
        path.push('/');
    }
    path.push_str(value);
}

impl Target {
    /// Xray `FillStreamRequest` / `FillPacketRequest`.
    fn build(
        &self,
        method: Method,
        session: &str,
        seq: &str,
        payload: Option<Bytes>,
        stream_body: bool,
    ) -> Result<Built> {
        let s = &self.settings;
        let mut headers = s.headers.clone();
        let mut path = s.path.clone();
        let mut query = s.query.clone();
        let mut cookies: Vec<String> = Vec::new();
        let mut data = None;
        if let Some(payload) = payload {
            match s.data_place {
                Place::Header | Place::Cookie => {
                    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload);
                    let mut rest = encoded.as_str();
                    let mut index = 0;
                    while !rest.is_empty() {
                        let n = (s.chunk.rand().max(1) as usize).min(rest.len());
                        let (chunk, tail) = rest.split_at(n);
                        rest = tail;
                        if s.data_place == Place::Header {
                            headers.insert(
                                header_name(&format!("{}-{index}", s.data_key))?,
                                HeaderValue::from_str(chunk)?,
                            );
                        } else {
                            cookies.push(format!("{}_{index}={chunk}", s.data_key));
                        }
                        index += 1;
                    }
                }
                _ => data = Some(payload),
            }
        }

        let base = format!("{}://{}", self.scheme(), self.authority);
        let url = |path: &str, query: &str| {
            if query.is_empty() {
                format!("{base}{path}")
            } else {
                format!("{base}{path}?{query}")
            }
        };
        let (place, key, name, tokenish) = if s.obfs {
            (
                s.pad_place,
                s.pad_key.as_str(),
                s.pad_header.clone(),
                s.tokenish,
            )
        } else {
            (Place::QueryInHeader, "x_padding", header::REFERER, false)
        };
        let pad = padding(tokenish, s.padding.rand());
        match place {
            Place::Header => {
                headers.insert(name, HeaderValue::from_str(&pad)?);
            }
            Place::QueryInHeader => {
                let value = format!("{}?{key}={pad}", url(&path, ""));
                headers.insert(name, HeaderValue::from_str(&value)?);
            }
            Place::Cookie => cookies.push(format!("{key}={pad}")),
            Place::Query => query_set(&mut query, key, &pad),
            _ => {}
        }

        for (value, place, key) in [
            (session, s.session_place, &s.session_key),
            (seq, s.seq_place, &s.seq_key),
        ] {
            if value.is_empty() {
                continue;
            }
            match place {
                Place::Path => append_path(&mut path, value),
                Place::Query => query_set(&mut query, key, value),
                Place::Header => {
                    headers.insert(header_name(key)?, HeaderValue::from_str(value)?);
                }
                Place::Cookie => cookies.push(format!("{key}={value}")),
                _ => {}
            }
        }
        if stream_body && !s.no_grpc {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/grpc"),
            );
        }
        if !cookies.is_empty() {
            let mut merged = Vec::new();
            for existing in headers.get_all(header::COOKIE) {
                if let Ok(value) = existing.to_str() {
                    for part in value.split(';').map(str::trim).filter(|p| !p.is_empty()) {
                        merged.push(part.to_owned());
                    }
                }
            }
            merged.extend(cookies);
            headers.insert(header::COOKIE, HeaderValue::from_str(&merged.join("; "))?);
        }
        let uri = match self.http {
            HttpVersion::H2 => url(&path, &query),
            HttpVersion::H1 => {
                headers.insert(header::HOST, HeaderValue::from_str(&self.authority)?);
                if seq.is_empty() {
                    // Go's HTTP/1.1 server drains the request body before
                    // replying unless the request closes the connection.
                    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
                }
                if query.is_empty() {
                    path
                } else {
                    format!("{path}?{query}")
                }
            }
        };
        Ok(Built {
            method,
            uri,
            headers,
            data,
        })
    }
}

type H1Sender = hyper::client::conn::http1::SendRequest<XBody>;

enum Sender {
    H1(H1Sender),
    H2(h2::Connection),
}

impl Sender {
    async fn send(&mut self, request: Request<XBody>) -> Result<Response<ResponseBody>> {
        Ok(match self {
            Sender::H1(s) => {
                s.ready().await?;
                s.send_request(request).await?.map(ResponseBody::Hyper)
            }
            Sender::H2(s) => s.send(request).await?.map(ResponseBody::H2),
        })
    }
}

/// One XMUX slot: a single H2 connection, or a pool of H1 connections.
struct HttpClient {
    target: Arc<Target>,
    dial: Arc<dyn Dial>,
    closed: AtomicBool,
    h2: tokio::sync::Mutex<Option<h2::Connection>>,
    h1_idle: Mutex<Vec<H1Sender>>,
}

impl HttpClient {
    async fn h1(&self) -> Result<H1Sender> {
        let stream = self.target.connect(&*self.dial).await?;
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .title_case_headers(true)
            .handshake(TokioIo::new(stream))
            .await?;
        tokio::spawn(async move {
            if let Err(error) = conn.await {
                tracing::debug!(%error, "xhttp h1 connection ended");
            }
        });
        Ok(sender)
    }

    async fn h2(&self) -> Result<h2::Connection> {
        let mut slot = self.h2.lock().await;
        match &*slot {
            Some(sender) if !sender.is_closed() => return Ok(sender.clone()),
            // The connection died while idle: reconnect within this call.
            _ => *slot = None,
        }
        let connect = async {
            let stream = self.target.connect(&*self.dial).await?;
            let settings = &self.target.settings;
            let keep_alive = match settings.xmux.h_keep_alive_period {
                0 => KeepAlive::WhenUsed,
                period @ 1.. => KeepAlive::Every(Duration::from_secs(period as u64)),
                _ => KeepAlive::Off,
            };
            h2::Connection::new(stream, settings.browser, keep_alive).await
        };
        match connect.await {
            Ok(sender) => {
                *slot = Some(sender.clone());
                Ok(sender)
            }
            Err(error) => {
                self.closed.store(true, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    /// Connection for a long-lived request (download GET, stream upload).
    async fn stream_sender(&self) -> Result<Sender> {
        match self.target.http {
            HttpVersion::H2 => Ok(Sender::H2(self.h2().await?)),
            // Like Xray, streams never share an HTTP/1.1 connection.
            HttpVersion::H1 => Ok(Sender::H1(self.h1().await?)),
        }
    }

    /// One packet-up upload request.
    async fn post(&self, built: &Built) -> Result<()> {
        let check = |status: StatusCode| {
            ensure!(status == StatusCode::OK, "xhttp upload got status {status}");
            Ok(())
        };
        if self.target.http == HttpVersion::H2 {
            let request = built.packet()?;
            let response = match self.h2().await?.send(request).await {
                Ok(response) => response.map(ResponseBody::H2),
                Err(error) => {
                    self.closed.store(true, Ordering::Relaxed);
                    return Err(error.into());
                }
            };
            check(response.status())?;
            let _ = response.into_body().drain().await;
            return Ok(());
        }
        loop {
            let pooled = self.h1_idle.lock().unwrap_or_else(|e| e.into_inner()).pop();
            let fresh = pooled.is_none();
            let mut sender = match pooled {
                Some(sender) if sender.is_closed() => continue,
                Some(sender) => sender,
                None => self.h1().await?,
            };
            let sent = async {
                sender.ready().await?;
                sender
                    .send_request(built.packet()?)
                    .await
                    .map_err(Into::into)
            };
            let response: Response<Incoming> = match sent.await {
                Ok(response) => response,
                // A pooled connection may have been closed by the peer meanwhile.
                Err(_) if !fresh => continue,
                Err(error) => return Err(error),
            };
            check(response.status())?;
            response.into_body().collect().await?;
            self.h1_idle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(sender);
            return Ok(());
        }
    }
}

struct XmuxClient {
    http: HttpClient,
    /// Remaining stream opens; -1 is unlimited.
    left_usage: AtomicI32,
    left_requests: AtomicI32,
    unreusable_at: Option<Instant>,
    running: AtomicI32,
}

impl XmuxClient {
    fn expired(&self, now: Instant) -> bool {
        self.unreusable_at.is_some_and(|at| now > at)
    }
}

struct Running(Vec<Arc<XmuxClient>>);

impl Drop for Running {
    fn drop(&mut self) {
        for client in &self.0 {
            client.running.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Xray `XmuxManager`.
struct Xmux {
    target: Arc<Target>,
    concurrency: i32,
    connections: i32,
    clients: Mutex<Vec<Arc<XmuxClient>>>,
}

impl Xmux {
    fn new(target: Target) -> Self {
        let cfg = &target.settings.xmux;
        Self {
            concurrency: cfg.max_concurrency.rand(),
            connections: cfg.max_connections.rand(),
            target: Arc::new(target),
            clients: Mutex::new(Vec::new()),
        }
    }

    fn get(&self, dial: &Arc<dyn Dial>) -> Arc<XmuxClient> {
        let cfg = &self.target.settings.xmux;
        let now = Instant::now();
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        clients.retain(|c| {
            !(c.http.closed.load(Ordering::Relaxed)
                || c.left_usage.load(Ordering::Relaxed) == 0
                || c.left_requests.load(Ordering::Relaxed) <= 0
                || c.expired(now))
        });
        let candidates: Vec<&Arc<XmuxClient>> = if self.concurrency > 0 {
            clients
                .iter()
                .filter(|c| c.running.load(Ordering::Relaxed) < self.concurrency)
                .collect()
        } else {
            clients.iter().collect()
        };
        let below_limit = self.connections > 0 && clients.len() < self.connections as usize;
        if candidates.is_empty() || below_limit {
            let reuse = cfg.c_max_reuse_times.rand();
            let requests = cfg.h_max_request_times.rand();
            let secs = cfg.h_max_reusable_secs.rand();
            let client = Arc::new(XmuxClient {
                http: HttpClient {
                    target: self.target.clone(),
                    dial: dial.clone(),
                    closed: AtomicBool::new(false),
                    h2: tokio::sync::Mutex::new(None),
                    h1_idle: Mutex::new(Vec::new()),
                },
                left_usage: AtomicI32::new(if reuse > 0 { reuse - 1 } else { -1 }),
                left_requests: AtomicI32::new(if requests > 0 { requests } else { i32::MAX }),
                unreusable_at: (secs > 0).then(|| now + Duration::from_secs(secs as u64)),
                running: AtomicI32::new(0),
            });
            clients.push(client.clone());
            return client;
        }
        let client = candidates[rand::thread_rng().gen_range(0..candidates.len())].clone();
        if client.left_usage.load(Ordering::Relaxed) > 0 {
            client.left_usage.fetch_sub(1, Ordering::Relaxed);
        }
        client
    }
}

pub struct ClientTarget {
    pub server: String,
    pub port: u16,
    pub settings: Settings,
    pub tls: Option<TlsWrap>,
    pub tls_server_name: Option<String>,
    pub http: HttpVersion,
}

impl ClientTarget {
    fn into_xmux(self) -> Xmux {
        let mut authority = if !self.settings.host.is_empty() {
            self.settings.host.clone()
        } else if let Some(name) = self.tls_server_name.filter(|n| !n.is_empty()) {
            name
        } else {
            self.server.clone()
        };
        if authority.contains(':')
            && !authority.starts_with('[')
            && authority.matches(':').count() > 1
        {
            authority = format!("[{authority}]");
        }
        Xmux::new(Target {
            server: self.server,
            port: self.port,
            settings: self.settings,
            tls: self.tls,
            http: self.http,
            authority,
        })
    }
}

/// XHTTP dialer shared by every connection of one outbound.
pub struct Client {
    up: Arc<Xmux>,
    down: Option<Xmux>,
}

impl Client {
    pub fn new(up: ClientTarget, down: Option<ClientTarget>) -> Self {
        Self {
            up: Arc::new(up.into_xmux()),
            down: down.map(ClientTarget::into_xmux),
        }
    }

    pub async fn open(&self, dial: Arc<dyn Dial>) -> Result<Stream> {
        let target = self.up.target.clone();
        let s = &target.settings;
        // Xray picks stream-one/stream-up for `auto` only with REALITY.
        let mode = match s.mode {
            Mode::Auto => Mode::PacketUp,
            mode => mode,
        };
        let session = if mode == Mode::StreamOne {
            String::new()
        } else {
            s.session_id()
        };
        let up = self.up.get(&dial);
        let down = match &self.down {
            Some(xmux) => xmux.get(&dial),
            None => up.clone(),
        };
        let mut running = vec![up.clone()];
        if !Arc::ptr_eq(&up, &down) {
            running.push(down.clone());
        }
        for client in &running {
            client.running.fetch_add(1, Ordering::Relaxed);
        }
        let running = Running(running);

        let cap = match mode {
            Mode::PacketUp => (s.max_post.to as usize).clamp(1, 1 << 20),
            _ => PIPE_CAP,
        };
        let pipe = Pipe::new(cap);
        let (body_tx, body_rx) = tokio::sync::oneshot::channel::<BodyResult>();
        let stream = XStream {
            reader: Reader::new(Source::Waiting(body_rx)),
            writer: pipe.clone(),
            _guard: Some(Box::new(running)),
        };

        // The request whose response body is the download stream.
        let (reader, request, body) = if mode == Mode::StreamOne {
            let built = target.build(s.method.clone(), "", "", None, true)?;
            (up.clone(), built, XBody::pipe(pipe.clone()))
        } else {
            let down_target = &down.http.target;
            let built = down_target.build(Method::GET, &session, "", None, false)?;
            (down.clone(), built, XBody::Empty)
        };
        reader.left_requests.fetch_sub(1, Ordering::Relaxed);
        let mut sender = reader.http.stream_sender().await?;
        let request = request.request(body)?;
        let failed = pipe.clone();
        tokio::spawn(async move {
            let result = match sender.send(request).await {
                Ok(response) if response.status() == StatusCode::OK => Ok(response.into_body()),
                Ok(response) => Err(anyhow!("xhttp download got status {}", response.status())),
                Err(error) => {
                    reader.http.closed.store(true, Ordering::Relaxed);
                    Err(error)
                }
            };
            if let Err(error) = &result {
                tracing::debug!(%error, "xhttp download request failed");
                failed.close_read();
            }
            let _ = body_tx.send(result);
            // Keeps an HTTP/1.1 connection alive until the stream is dropped.
            drop(sender);
        });

        match mode {
            Mode::StreamOne => {}
            Mode::StreamUp => {
                up.left_requests.fetch_sub(1, Ordering::Relaxed);
                let built = target.build(s.method.clone(), &session, "", None, true)?;
                let request = built.request(XBody::pipe(pipe.clone()))?;
                let mut sender = up.http.stream_sender().await?;
                tokio::spawn(async move {
                    match sender.send(request).await {
                        Ok(response) => {
                            let ok = response.status() == StatusCode::OK;
                            // Dropping the response early would also abort the upload.
                            let _ = response.into_body().drain().await;
                            if !ok {
                                pipe.close_read();
                            }
                        }
                        Err(error) => {
                            tracing::debug!(%error, "xhttp stream-up request failed");
                            pipe.close_read();
                        }
                    }
                });
            }
            _ => {
                tokio::spawn(upload_packets(self.up.clone(), dial, up, pipe, session));
            }
        }
        Ok(Box::new(stream))
    }
}

/// packet-up upload: batches written bytes into sequenced requests.
async fn upload_packets(
    xmux: Arc<Xmux>,
    dial: Arc<dyn Dial>,
    mut client: Arc<XmuxClient>,
    pipe: Pipe,
    session: String,
) {
    let target = xmux.target.clone();
    let s = &target.settings;
    let max = s.max_post.rand().max(1) as usize;
    let parallel = match target.http {
        HttpVersion::H1 => 1,
        HttpVersion::H2 => H2_UPLOAD_PARALLEL,
    };
    let permits = Arc::new(tokio::sync::Semaphore::new(parallel));
    let mut last: Option<Instant> = None;
    let mut seq = 0u64;
    while let Some(chunk) = pipe.take(max).await {
        if s.min_interval.from > 0
            && let Some(last) = last
        {
            let wait = Duration::from_millis(s.min_interval.rand() as u64);
            tokio::time::sleep_until((last + wait).into()).await;
        }
        let now = Instant::now();
        last = Some(now);
        if client.left_requests.fetch_sub(1, Ordering::Relaxed) <= 1 || client.expired(now) {
            client = xmux.get(&dial);
        }
        let built = match target.build(
            s.method.clone(),
            &session,
            &seq.to_string(),
            Some(chunk),
            false,
        ) {
            Ok(built) => built,
            Err(error) => {
                tracing::debug!(%error, "xhttp upload request invalid");
                break;
            }
        };
        seq += 1;
        let Ok(permit) = permits.clone().acquire_owned().await else {
            break;
        };
        let (client, pipe) = (client.clone(), pipe.clone());
        tokio::spawn(async move {
            if let Err(error) = client.http.post(&built).await {
                tracing::debug!(%error, "xhttp upload failed");
                pipe.close_read();
            }
            drop(permit);
        });
    }
}

// ------------------------------------------------------------------- server

/// packet-up reassembly state of one session.
struct Reorder {
    next: u64,
    pending: BTreeMap<u64, Bytes>,
    /// Bytes in `pending`, also counted in `total`.
    bytes: usize,
    /// Pending bytes of every session of the server.
    total: Arc<AtomicUsize>,
    /// The session was torn down; later packets are refused.
    dead: bool,
}

impl Reorder {
    fn insert(&mut self, seq: u64, payload: Bytes) {
        let added = payload.len();
        let replaced = self.pending.insert(seq, payload).map_or(0, |old| old.len());
        self.bytes = self.bytes + added - replaced;
        self.total.fetch_add(added, Ordering::Relaxed);
        self.total.fetch_sub(replaced, Ordering::Relaxed);
    }

    fn pop_next(&mut self) -> Option<Bytes> {
        let data = self.pending.remove(&self.next)?;
        self.next += 1;
        self.bytes -= data.len();
        self.total.fetch_sub(data.len(), Ordering::Relaxed);
        Some(data)
    }

    fn kill(&mut self) {
        self.dead = true;
        self.pending.clear();
        self.total.fetch_sub(self.bytes, Ordering::Relaxed);
        self.bytes = 0;
    }
}

impl Drop for Reorder {
    fn drop(&mut self) {
        self.kill();
    }
}

struct ByteGuard {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl ByteGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        Self { counter, bytes: 0 }
    }

    fn try_add(&mut self, n: usize, limit: usize) -> bool {
        let prev = self.counter.fetch_add(n, Ordering::Relaxed);
        self.bytes += n;
        prev.saturating_add(n) <= limit
    }
}

impl Drop for ByteGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_sub(self.bytes, Ordering::Relaxed);
        }
    }
}

struct Session {
    upload: Pipe,
    order: tokio::sync::Mutex<Reorder>,
    reaper: Mutex<Option<tokio::task::AbortHandle>>,
    has_stream: AtomicBool,
    /// Only changed under the `Sessions` lock.
    connected: AtomicBool,
    closed: AtomicBool,
    done: tokio::sync::Notify,
}

impl Session {
    fn stop_reaper(&self) {
        if let Some(handle) = self.reaper.lock().unwrap_or_else(|e| e.into_inner()).take() {
            handle.abort();
        }
    }

    async fn cancelled(&self) {
        let notified = self.done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }
}

struct SessionGuard {
    server: Arc<Server>,
    id: String,
    session: Arc<Session>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.server.remove(&self.id, &self.session);
    }
}

#[derive(Default)]
struct Sessions {
    live: HashMap<String, Arc<Session>>,
    /// Live sessions without a download request.
    waiting: usize,
    ended: HashSet<String>,
    ended_at: VecDeque<(Instant, String)>,
}

impl Sessions {
    fn forget_old(&mut self, now: Instant) {
        while let Some((at, _)) = self.ended_at.front()
            && (self.ended_at.len() > MAX_ENDED_SESSIONS || now.duration_since(*at) > SESSION_TTL)
        {
            if let Some((_, id)) = self.ended_at.pop_front() {
                self.ended.remove(&id);
            }
        }
    }
}

/// Receives each accepted XHTTP connection as a byte stream.
pub type OnStream = Arc<dyn Fn(Stream, SocketAddr) + Send + Sync>;

pub struct Server {
    settings: Settings,
    sessions: Mutex<Sessions>,
    pending_bytes: Arc<AtomicUsize>,
    in_flight_bytes: Arc<AtomicUsize>,
}

fn respond(status: StatusCode, headers: HeaderMap, body: XBody) -> Response<XBody> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn host_only(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split_once(']').map_or(host, |(h, _)| h);
    }
    match host.rsplit_once(':') {
        Some((h, port))
            if !h.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => host,
    }
}

impl Server {
    pub fn new(settings: Settings) -> Arc<Self> {
        Arc::new(Self {
            settings,
            sessions: Mutex::new(Sessions::default()),
            pending_bytes: Arc::new(AtomicUsize::new(0)),
            in_flight_bytes: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn sessions(&self) -> std::sync::MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn remove(&self, id: &str, session: &Arc<Session>) {
        let mut was_connected = session.connected.load(Ordering::Relaxed);
        let mut sessions = self.sessions();
        if sessions
            .live
            .get(id)
            .is_some_and(|s| Arc::ptr_eq(s, session))
        {
            sessions.live.remove(id);
            was_connected = session.connected.load(Ordering::Relaxed);
            if !was_connected {
                sessions.waiting -= 1;
            }
            let now = Instant::now();
            if sessions.ended.insert(id.to_owned()) {
                sessions.ended_at.push_back((now, id.to_owned()));
            }
            sessions.forget_old(now);
        }
        drop(sessions);
        session.stop_reaper();
        session.closed.store(true, Ordering::Release);
        session.done.notify_waiters();
        if was_connected {
            session.upload.close_write();
        } else {
            session.upload.close_read();
        }
        // A request holding the lock notices the end of the session and drops
        // the buffered packets itself.
        if let Ok(mut order) = session.order.try_lock() {
            order.kill();
        }
    }

    /// Marks the download request of `session` as arrived; false if it
    /// already had one or was reaped meanwhile.
    fn connect(&self, id: &str, session: &Arc<Session>) -> bool {
        let mut sessions = self.sessions();
        if !sessions
            .live
            .get(id)
            .is_some_and(|s| Arc::ptr_eq(s, session))
            || session.connected.swap(true, Ordering::Relaxed)
        {
            return false;
        }
        sessions.waiting -= 1;
        drop(sessions);
        session.stop_reaper();
        true
    }

    /// Looks up or creates the session. `GONE`: the session already ended
    /// (a late upload). `TOO_MANY_REQUESTS`: too many sessions are waiting
    /// for their download request.
    fn upsert(self: &Arc<Self>, id: &str) -> Result<Arc<Session>, StatusCode> {
        let mut sessions = self.sessions();
        if let Some(session) = sessions.live.get(id) {
            return Ok(session.clone());
        }
        sessions.forget_old(Instant::now());
        if sessions.ended.contains(id) {
            return Err(StatusCode::GONE);
        }
        if sessions.waiting >= MAX_WAITING_SESSIONS {
            tracing::debug!("xhttp has too many sessions without a download request");
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let session = Arc::new(Session {
            upload: Pipe::new(PIPE_CAP),
            order: tokio::sync::Mutex::new(Reorder {
                next: 0,
                pending: BTreeMap::new(),
                bytes: 0,
                total: self.pending_bytes.clone(),
                dead: false,
            }),
            reaper: Mutex::new(None),
            has_stream: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            done: tokio::sync::Notify::new(),
        });
        sessions.live.insert(id.to_owned(), session.clone());
        sessions.waiting += 1;
        drop(sessions);
        // Uploads without a download GET are reaped after the TTL.
        let (server, id, reaped) = (
            Arc::downgrade(self),
            id.to_owned(),
            Arc::downgrade(&session),
        );
        let task = tokio::spawn(async move {
            tokio::time::sleep(SESSION_TTL).await;
            if let (Some(server), Some(reaped)) = (server.upgrade(), reaped.upgrade())
                && !reaped.connected.load(Ordering::Relaxed)
            {
                server.remove(&id, &reaped);
            }
        });
        *session.reaper.lock().unwrap_or_else(|e| e.into_inner()) = Some(task.abort_handle());
        if session.connected.load(Ordering::Relaxed) || session.closed.load(Ordering::Acquire) {
            session.stop_reaper();
        }
        Ok(session)
    }

    /// Serves HTTP/1.1 or cleartext/negotiated HTTP/2 on one accepted connection.
    pub async fn serve(
        self: &Arc<Self>,
        stream: Stream,
        source: SocketAddr,
        on_stream: OnStream,
    ) -> Result<()> {
        let s = &self.settings;
        let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        {
            let mut h1 = builder.http1();
            h1.timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(4));
            // Go's `MaxHeaderBytes` allows 4096 bytes of slop.
            h1.max_buf_size(s.max_header.max(4096) + 4096);
        }
        {
            let mut h2 = builder.http2();
            h2.timer(TokioTimer::new());
            h2.max_header_list_size((s.max_header + 4096).min(u32::MAX as usize) as u32);
            if let Some(v) = s.h2.max_concurrent_streams {
                h2.max_concurrent_streams(v);
            }
            if let Some(v) = s.h2.max_read_frame_size {
                h2.max_frame_size(v);
            }
            if let Some(v) = s.h2.max_receive_buffer_per_connection {
                h2.initial_connection_window_size(v);
            }
            if let Some(v) = s.h2.max_receive_buffer_per_stream {
                h2.initial_stream_window_size(v);
            }
            if let Some(v) = s.h2.send_ping_timeout.filter(|v| *v > 0) {
                h2.keep_alive_interval(Duration::from_secs(v));
            }
            if let Some(v) = s.h2.ping_timeout.filter(|v| *v > 0) {
                h2.keep_alive_timeout(Duration::from_secs(v));
            }
        }
        let service = hyper::service::service_fn(|request: Request<Incoming>| {
            let (server, on_stream) = (self.clone(), on_stream.clone());
            async move { Ok::<_, Infallible>(server.handle(request, source, on_stream).await) }
        });
        builder
            .serve_connection(TokioIo::new(stream), service)
            .await
            .map_err(|error| anyhow!("xhttp connection: {error}"))
    }

    /// Xray `requestHandler.ServeHTTP`.
    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        source: SocketAddr,
        on_stream: OnStream,
    ) -> Response<XBody> {
        let s = &self.settings;
        let empty = |status| respond(status, HeaderMap::new(), XBody::Empty);
        let (parts, body) = request.into_parts();
        let (uri, method, rh) = (&parts.uri, &parts.method, &parts.headers);
        if !s.host.is_empty() {
            let host = match uri.authority() {
                Some(authority) => authority.as_str(),
                None => header_str(rh, "host"),
            };
            if !host_only(host).eq_ignore_ascii_case(host_only(&s.host)) {
                return empty(StatusCode::NOT_FOUND);
            }
        }
        if !uri.path().starts_with(&s.path) {
            return empty(StatusCode::NOT_FOUND);
        }

        let mut headers = HeaderMap::new();
        let set = |headers: &mut HeaderMap, name: HeaderName, value: &str| {
            if let Ok(value) = HeaderValue::from_str(value) {
                headers.insert(name, value);
            }
        };
        // CORS, for Xray's browser dialer.
        let origin = header_str(rh, "origin");
        set(
            &mut headers,
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            if origin.is_empty() { "*" } else { origin },
        );
        if [s.session_place, s.seq_place, s.data_place].contains(&Place::Cookie)
            || s.pad_place == Place::Cookie
        {
            set(
                &mut headers,
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                "true",
            );
        }
        let preflight = header_str(rh, "access-control-request-method");
        if method == Method::OPTIONS {
            set(
                &mut headers,
                header::ACCESS_CONTROL_ALLOW_METHODS,
                if preflight.is_empty() { "*" } else { preflight },
            );
            let wanted = header_str(rh, "access-control-request-headers");
            set(
                &mut headers,
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                if wanted.is_empty() { "*" } else { wanted },
            );
        }
        let pad_len = s.padding.rand();
        if s.obfs {
            let pad = padding(s.tokenish, pad_len);
            match s.pad_place {
                Place::Header => set(&mut headers, s.pad_header.clone(), &pad),
                Place::QueryInHeader => set(
                    &mut headers,
                    s.pad_header.clone(),
                    &format!("?{}={pad}", s.pad_key),
                ),
                Place::Cookie => set(
                    &mut headers,
                    header::SET_COOKIE,
                    &format!("{}={pad}; Path=/", s.pad_key),
                ),
                _ => {}
            }
        } else {
            set(
                &mut headers,
                HeaderName::from_static("x-padding"),
                &padding(false, pad_len),
            );
        }
        // Only a real preflight carries Access-Control-Request-Method; a bare
        // OPTIONS may be an upload with `uplink-http-method: OPTIONS`.
        if method == Method::OPTIONS && !preflight.is_empty() {
            return respond(StatusCode::OK, headers, XBody::Empty);
        }

        let pad = s.request_padding(uri, rh);
        if !s.padding_valid(&pad) {
            tracing::debug!(len = pad.len(), "xhttp invalid padding");
            return respond(StatusCode::BAD_REQUEST, headers, XBody::Empty);
        }
        let obfs_accepted = s.obfs && !pad.is_empty();

        // Xray `ExtractMetaFromRequest`.
        let mut subpath = uri.path()[s.path.len()..].split('/');
        let mut meta = |place: Place, key: &str| -> String {
            match place {
                Place::Path => subpath.next().unwrap_or("").to_owned(),
                Place::Query => query_get(uri.query(), key),
                Place::Header => header_str(rh, key).to_owned(),
                Place::Cookie => cookie(rh, key).unwrap_or_default(),
                _ => String::new(),
            }
        };
        let session_id = meta(s.session_place, &s.session_key);
        let seq = meta(s.seq_place, &s.seq_key);

        let allows = |mode: Mode| s.mode == Mode::Auto || s.mode == mode;
        let uplink = method != Method::GET || !seq.is_empty();
        if session_id.is_empty() {
            if !allows(Mode::StreamOne) && s.mode != Mode::StreamUp {
                return respond(StatusCode::BAD_REQUEST, headers, XBody::Empty);
            }
        } else if uplink {
            if seq.is_empty() {
                if !allows(Mode::StreamUp) {
                    return respond(StatusCode::BAD_REQUEST, headers, XBody::Empty);
                }
            } else if !allows(Mode::PacketUp) {
                return respond(StatusCode::BAD_REQUEST, headers, XBody::Empty);
            }
        }
        let parsed_seq = if uplink && !session_id.is_empty() && !seq.is_empty() {
            let Ok(n) = seq.parse::<u64>() else {
                return respond(StatusCode::INTERNAL_SERVER_ERROR, headers, XBody::Empty);
            };
            Some(n)
        } else {
            None
        };
        let session = if session_id.is_empty() {
            None
        } else {
            match self.upsert(&session_id) {
                Ok(session) => Some(session),
                Err(status) => return respond(status, headers, XBody::Empty),
            }
        };
        let no_store = HeaderValue::from_static("no-store");

        if let (true, Some(session)) = (uplink, &session) {
            if seq.is_empty() {
                // stream-up
                if session.has_stream.swap(true, Ordering::Relaxed) {
                    return respond(StatusCode::CONFLICT, headers, XBody::Empty);
                }
                headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
                headers.insert(header::CACHE_CONTROL, no_store);
                let keepalive = Pipe::new(PIPE_CAP);
                let pad = (!header_str(rh, "referer").is_empty() || obfs_accepted)
                    && s.stream_up_secs.to > 0;
                let (server, session, out) = (self.clone(), session.clone(), keepalive.clone());
                tokio::spawn(async move {
                    let s = &server.settings;
                    let padding = async {
                        if !pad {
                            return std::future::pending().await;
                        }
                        loop {
                            let bytes = vec![b'X'; s.padding.rand().max(0) as usize];
                            if out.write_all(&bytes).await.is_err() {
                                break;
                            }
                            let secs = s.stream_up_secs.rand().max(1) as u64;
                            tokio::time::sleep(Duration::from_secs(secs)).await;
                        }
                    };
                    let upload = async {
                        let mut body = body;
                        while let Some(frame) = body.frame().await {
                            let Ok(frame) = frame else {
                                // Reset or truncated request, not an end of stream.
                                session.upload.fail("xhttp upload stream aborted");
                                break;
                            };
                            if let Ok(data) = frame.into_data()
                                && session.upload.write_all(&data).await.is_err()
                            {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        () = session.cancelled() => {}
                        _ = padding => {}
                        _ = upload => {}
                    }
                    session.upload.close_write();
                    out.close_write();
                });
                return respond(StatusCode::OK, headers, XBody::pipe(keepalive));
            }

            // packet-up
            let Some(seq) = parsed_seq else {
                return respond(StatusCode::INTERNAL_SERVER_ERROR, headers, XBody::Empty);
            };
            if session.has_stream.load(Ordering::Relaxed) || session.closed.load(Ordering::Acquire)
            {
                return respond(StatusCode::INTERNAL_SERVER_ERROR, headers, XBody::Empty);
            }
            let max = s.max_post.to.max(0) as usize;
            let decode = |chunks: String| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(chunks)
                    .ok()
            };
            let mut in_flight = ByteGuard::new(self.in_flight_bytes.clone());
            let mut payload = Vec::new();
            let append_payload = |data: &[u8],
                                  payload: &mut Vec<u8>,
                                  guard: &mut ByteGuard|
             -> Result<(), StatusCode> {
                if payload.len().saturating_add(data.len()) > max {
                    tracing::debug!(
                        max,
                        "xhttp upload exceeds sc-max-each-post-bytes; raise it on the server"
                    );
                    session.upload.fail("xhttp upload packet too large");
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                // Without a download nobody has authenticated or reads the upload yet.
                if !session.connected.load(Ordering::Relaxed)
                    && !guard.try_add(data.len(), MAX_PENDING_BYTES)
                {
                    session.upload.fail("xhttp upload buffer limit exceeded");
                    return Err(StatusCode::TOO_MANY_REQUESTS);
                }
                payload.extend_from_slice(data);
                Ok(())
            };
            if matches!(s.data_place, Place::Auto | Place::Header) {
                let mut chunks = String::new();
                for index in 0.. {
                    let chunk = header_str(rh, &format!("{}-{index}", s.data_key));
                    if chunk.is_empty() {
                        break;
                    }
                    chunks.push_str(chunk);
                }
                match decode(chunks) {
                    Some(data) => {
                        if let Err(status) = append_payload(&data, &mut payload, &mut in_flight) {
                            return respond(status, headers, XBody::Empty);
                        }
                    }
                    None => return respond(StatusCode::BAD_REQUEST, headers, XBody::Empty),
                }
            }
            if matches!(s.data_place, Place::Auto | Place::Cookie) {
                let mut chunks = String::new();
                for index in 0.. {
                    match cookie(rh, &format!("{}_{index}", s.data_key)) {
                        Some(chunk) => chunks.push_str(&chunk),
                        None => break,
                    }
                }
                match decode(chunks) {
                    Some(data) => {
                        if let Err(status) = append_payload(&data, &mut payload, &mut in_flight) {
                            return respond(status, headers, XBody::Empty);
                        }
                    }
                    None => return respond(StatusCode::BAD_REQUEST, headers, XBody::Empty),
                }
            }
            let mut body_len = 0;
            if matches!(s.data_place, Place::Auto | Place::Body) {
                if body.size_hint().lower() > max as u64 {
                    session.upload.fail("xhttp upload packet too large");
                    return respond(StatusCode::PAYLOAD_TOO_LARGE, headers, XBody::Empty);
                }
                let mut body = body;
                loop {
                    let next = tokio::select! {
                        () = session.cancelled() => {
                            return respond(StatusCode::GONE, headers, XBody::Empty);
                        }
                        res = tokio::time::timeout(SESSION_TTL, body.frame()) => match res {
                            Ok(frame) => frame,
                            Err(_) => {
                                session.upload.fail("xhttp upload packet timed out");
                                return respond(StatusCode::REQUEST_TIMEOUT, headers, XBody::Empty);
                            }
                        },
                    };
                    let Some(frame) = next else { break };
                    let Ok(frame) = frame else {
                        // The packet is lost, which leaves a hole in the stream.
                        session.upload.fail("xhttp upload packet aborted");
                        return respond(StatusCode::BAD_REQUEST, headers, XBody::Empty);
                    };
                    if let Ok(data) = frame.into_data() {
                        body_len += data.len();
                        if let Err(status) = append_payload(&data, &mut payload, &mut in_flight) {
                            return respond(status, headers, XBody::Empty);
                        }
                    }
                }
            }
            if session.has_stream.load(Ordering::Relaxed)
                || !self.push(session, seq, payload.into()).await
            {
                return respond(StatusCode::INTERNAL_SERVER_ERROR, headers, XBody::Empty);
            }
            if body_len == 0 {
                // Bodiless methods are cacheable by default.
                headers.insert(header::CACHE_CONTROL, no_store);
            }
            return respond(StatusCode::OK, headers, XBody::Empty);
        }

        if method != Method::GET && session.is_some() {
            return respond(StatusCode::METHOD_NOT_ALLOWED, headers, XBody::Empty);
        }
        // stream-down (session) or stream-one (no session)
        headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
        headers.insert(header::CACHE_CONTROL, no_store);
        if !s.no_sse {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            );
        }
        let down = Pipe::new(PIPE_CAP);
        let (source_half, stream_guard, on_drop): (
            Source,
            Option<Box<dyn Send + Sync>>,
            Option<OnBodyDrop>,
        ) = match session {
            Some(session) => {
                if !self.connect(&session_id, &session) {
                    return respond(StatusCode::CONFLICT, headers, XBody::Empty);
                }
                let guard = Box::new(SessionGuard {
                    server: self.clone(),
                    id: session_id.clone(),
                    session: session.clone(),
                });
                let (server, id, closing) = (self.clone(), session_id, session.clone());
                (
                    Source::Pipe(session.upload.clone()),
                    Some(guard),
                    // The client may still finish a stream-up request. In packet-up
                    // mode nothing else would tell that the client has left.
                    Some(Box::new(move |clean| {
                        if !clean || !closing.has_stream.load(Ordering::Relaxed) {
                            server.remove(&id, &closing);
                        }
                    })),
                )
            }
            None => (Source::Body(ResponseBody::Hyper(body)), None, None),
        };
        on_stream(
            Box::new(XStream {
                reader: Reader::new(source_half),
                writer: down.clone(),
                _guard: stream_guard,
            }),
            source,
        );
        respond(
            StatusCode::OK,
            headers,
            XBody::Pipe(PipeBody {
                pipe: down,
                on_drop,
            }),
        )
    }

    /// Queues one packet-up payload; false tears the session down.
    async fn push(&self, session: &Session, seq: u64, payload: Bytes) -> bool {
        /// The rest of a packet is lost if its request ends during the write.
        struct Unfinished<'a>(Option<&'a Pipe>);
        impl Drop for Unfinished<'_> {
            fn drop(&mut self) {
                if let Some(upload) = self.0 {
                    upload.fail("xhttp upload packet aborted");
                }
            }
        }

        // Packets wait here while the reader is slow, which slows the client down.
        let mut order = tokio::select! {
            order = session.order.lock() => order,
            () = session.cancelled() => return false,
        };
        if order.dead {
            return false;
        }
        if seq >= order.next {
            order.insert(seq, payload);
        }
        while let Some(data) = order.pop_next() {
            let mut unfinished = Unfinished(Some(&session.upload));
            let written = tokio::select! {
                written = session.upload.write_all(&data) => written.is_ok(),
                () = session.cancelled() => false,
            };
            unfinished.0 = None;
            if !written {
                order.kill();
                return false;
            }
        }
        if order.pending.len() > self.settings.max_buffered
            || self.pending_bytes.load(Ordering::Relaxed) > MAX_PENDING_BYTES
        {
            // The reassembly buffer is bounded; the stream cannot continue
            // past the missing packets, so the reader gets an error.
            order.kill();
            session
                .upload
                .fail("xhttp upload reassembly buffer overflow");
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Tcp;

    impl Dial for Tcp {
        fn dial(&self, server: String, port: u16) -> BoxFuture<Result<Stream>> {
            Box::pin(async move {
                Ok(Box::new(tokio::net::TcpStream::connect((server, port)).await?) as Stream)
            })
        }
    }

    fn settings(value: serde_json::Value) -> Result<Settings> {
        let config: XhttpConfig<()> = serde_json::from_value(value)?;
        Ok(config.validate()?.settings)
    }

    async fn echo_server(config: serde_json::Value) -> Result<(u16, Arc<AtomicI32>)> {
        let live = Arc::new(AtomicI32::new(0));
        let counter = live.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = Server::new(settings(config)?);
        let on_stream: OnStream = Arc::new(move |stream, _| {
            let counter = counter.clone();
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
                counter.fetch_sub(1, Ordering::Relaxed);
            });
        });
        tokio::spawn(async move {
            while let Ok((stream, source)) = listener.accept().await {
                let (server, on_stream) = (server.clone(), on_stream.clone());
                tokio::spawn(async move {
                    let _ = server.serve(Box::new(stream), source, on_stream).await;
                });
            }
        });
        Ok((port, live))
    }

    async fn roundtrip(
        server: serde_json::Value,
        client: serde_json::Value,
        http: HttpVersion,
    ) -> Result<()> {
        let size = match client.get("sc-max-each-post-bytes") {
            Some(_) => 150_000,
            None => 700_000,
        };
        let (port, live) = echo_server(server).await?;
        let client = Client::new(
            ClientTarget {
                server: "127.0.0.1".into(),
                port,
                settings: settings(client)?,
                tls: None,
                tls_server_name: None,
                http,
            },
            None,
        );
        let dial: Arc<dyn Dial> = Arc::new(Tcp);
        for round in 0..3 {
            let stream = client.open(dial.clone()).await?;
            let (mut r, mut w) = tokio::io::split(stream);
            let data: Vec<u8> = (0..size + round).map(|i| (i * 31 % 251) as u8).collect();
            let sent = data.clone();
            let writer = tokio::spawn(async move {
                for chunk in sent.chunks(9_000) {
                    w.write_all(chunk).await?;
                }
                w.shutdown().await?;
                anyhow::Ok(w)
            });
            // packet-up has no upload EOF, so read by length.
            let mut got = vec![0; data.len()];
            tokio::time::timeout(Duration::from_secs(30), r.read_exact(&mut got))
                .await
                .context("echo timed out")??;
            let w = writer.await??;
            ensure!(got == data, "echo mismatch");
            drop((r, w));
        }
        // Dropping the client stream must end the server side.
        tokio::time::timeout(Duration::from_secs(10), async {
            while live.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("server streams leaked")?;
        Ok(())
    }

    #[tokio::test]
    async fn modes_roundtrip() -> Result<()> {
        use serde_json::json;
        for http in [HttpVersion::H1, HttpVersion::H2] {
            for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
                let config = json!({ "path": "/xh", "mode": mode, "sc-min-posts-interval-ms": 1 });
                roundtrip(json!({ "path": "/xh" }), config, http)
                    .await
                    .with_context(|| format!("{http:?} {mode}"))?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn placements_roundtrip() -> Result<()> {
        use serde_json::json;
        let cases = [
            json!({
                "path": "/a?ed=1", "host": "x.example", "mode": "packet-up",
                "session-id-placement": "query", "seq-placement": "header",
                "uplink-data-placement": "header", "x-padding-obfs-mode": true,
                "x-padding-placement": "cookie", "x-padding-method": "tokenish",
                "x-padding-bytes": "200-300", "sc-min-posts-interval-ms": 0,
                "sc-max-each-post-bytes": 3000, "uplink-chunk-size": "100-900"
            }),
            json!({
                "path": "/b", "mode": "packet-up", "uplink-http-method": "GET",
                "session-id-placement": "cookie", "seq-placement": "query",
                "uplink-data-placement": "cookie", "x-padding-obfs-mode": true,
                "x-padding-placement": "header", "x-padding-header": "X-Pad",
                "session-id-table": "base36", "session-id-length": "12-16",
                "sc-min-posts-interval-ms": 0, "sc-max-each-post-bytes": 3000,
                "server-max-header-bytes": 16384
            }),
            json!({
                "path": "/c", "mode": "stream-up", "session-id-placement": "header",
                "x-padding-obfs-mode": true, "x-padding-placement": "query",
                "no-grpc-header": true, "no-sse-header": true,
                "xmux": { "max-concurrency": "1-2", "c-max-reuse-times": 2 }
            }),
        ];
        for http in [HttpVersion::H1, HttpVersion::H2] {
            for case in &cases {
                roundtrip(case.clone(), case.clone(), http)
                    .await
                    .with_context(|| format!("{http:?} {case}"))?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_bad_requests() -> Result<()> {
        use serde_json::json;
        let (port, _) = echo_server(json!({ "path": "/xh", "mode": "packet-up" })).await?;
        for (path, status) in [
            ("/other", "404"),
            ("/xh/abc", "400"),
            (&*format!("/xh/abc?x_padding={}", "X".repeat(50)), "400"),
            (&*format!("/xh/?x_padding={}", "X".repeat(200)), "400"),
        ] {
            let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            tcp.write_all(
                format!("GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await?;
            let mut out = Vec::new();
            tcp.read_to_end(&mut out).await?;
            let line = String::from_utf8_lossy(&out);
            ensure!(
                line.starts_with(&format!("HTTP/1.1 {status}")),
                "{path}: {line}"
            );
        }
        Ok(())
    }

    #[test]
    fn config_validation() {
        use serde_json::json;
        let s = settings(json!({})).unwrap();
        assert_eq!(s.path, "/");
        assert_eq!(s.padding, Range::new(100, 1000));
        assert_eq!(s.max_post, Range::new(1_000_000, 1_000_000));
        assert_eq!(s.xmux.max_connections, Range::new(3, 3));
        assert!(s.headers.contains_key("user-agent"));
        for bad in [
            json!({ "mode": "nope" }),
            json!({ "headers": { "Host": "a" } }),
            json!({ "x-padding-bytes": "0-10" }),
            json!({ "mode": "stream-up", "uplink-http-method": "GET" }),
            json!({ "mode": "stream-one", "uplink-data-placement": "header" }),
            json!({ "session-id-table": "hex", "session-id-length": 4 }),
            json!({ "xmux": { "max-connections": 2, "max-concurrency": 2 } }),
            json!({ "unknown": 1 }),
            json!({ "session-id-placement": "cookie", "session-id-key": "a b" }),
            json!({ "seq-placement": "cookie", "seq-key": "a;b" }),
            json!({ "mode": "packet-up", "uplink-data-placement": "cookie", "uplink-data-key": "a=b" }),
            json!({ "x-padding-obfs-mode": true, "x-padding-placement": "cookie", "x-padding-key": "a,b" }),
            json!({ "x-padding-obfs-mode": true, "x-padding-key": "a&b" }),
            json!({
                "mode": "packet-up", "uplink-data-placement": "header",
                "server-max-header-bytes": 1500
            }),
        ] {
            assert!(settings(bad.clone()).is_err(), "{bad}");
        }
        let pad = padding(true, 300);
        assert!((huffman_len(&pad) - 300).abs() <= TOKENISH_TOLERANCE);
        // Query keys are percent-encoded, so any key is fine there.
        settings(json!({ "session-id-placement": "query", "session-id-key": "a b&c" })).unwrap();
    }

    /// Posts carried in headers or cookies must fit the server's header limit.
    #[tokio::test]
    async fn header_placement_fits_the_header_limit() -> Result<()> {
        use serde_json::json;
        for (place, http) in [("header", HttpVersion::H1), ("cookie", HttpVersion::H2)] {
            let config = json!({
                "path": "/h", "mode": "packet-up", "uplink-data-placement": place,
                "sc-min-posts-interval-ms": 0, "sc-max-each-post-bytes": 90000
            });
            let s = settings(json!({ "mode": "packet-up", "uplink-data-placement": place }))?;
            // 8192 - 1024 reserve - 1000 padding, as raw bytes of base64.
            assert_eq!(s.max_post, Range::new(4626, 4626));
            let explicit = settings(json!({
                "mode": "packet-up", "uplink-data-placement": place,
                "sc-max-each-post-bytes": "100-90000"
            }))?;
            assert_eq!(explicit.max_post, Range::new(100, 4626));
            // Without the limit a 90000-byte post would be one ~120 KiB request head.
            roundtrip(config.clone(), config, http)
                .await
                .with_context(|| format!("{http:?} {place}"))?;
        }
        let body = settings(json!({ "mode": "packet-up" }))?;
        assert_eq!(body.max_post, Range::new(1_000_000, 1_000_000));
        Ok(())
    }

    #[tokio::test]
    async fn pipe_reports_a_cut_off_writer() {
        let pipe = Pipe::new(64);
        pipe.write_all(b"abc").await.unwrap();
        pipe.fail("cut off");
        let mut reader = Reader::new(Source::Pipe(pipe.clone()));
        let mut buf = [0u8; 8];
        let mut out = ReadBuf::new(&mut buf);
        poll_fn(|cx| reader.poll_read(cx, &mut out)).await.unwrap();
        assert_eq!(out.filled(), b"abc");
        let error = poll_fn(|cx| reader.poll_read(cx, &mut out))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        // A clean close is still an end of stream, also after a later failure.
        let pipe = Pipe::new(64);
        pipe.close_write();
        pipe.fail("late");
        let mut reader = Reader::new(Source::Pipe(pipe));
        let mut out = ReadBuf::new(&mut buf);
        poll_fn(|cx| reader.poll_read(cx, &mut out)).await.unwrap();
        assert!(out.filled().is_empty());
    }

    #[tokio::test]
    async fn waiting_sessions_are_capped() -> Result<()> {
        let server = Server::new(settings(serde_json::json!({}))?);
        let mut held = Vec::new();
        for i in 0..MAX_WAITING_SESSIONS {
            held.push(
                server
                    .upsert(&format!("s{i}"))
                    .map_err(|s| anyhow!("{s}"))?,
            );
        }
        assert_eq!(
            server.upsert("extra").err(),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
        // A session with a download request no longer counts.
        assert!(server.connect("s0", &held[0]));
        assert!(!server.connect("s0", &held[0]));
        assert!(server.upsert("extra").is_ok());
        // Neither does a reaped one.
        assert_eq!(
            server.upsert("more").err(),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
        server.remove("s1", &held[1]);
        assert!(server.upsert("more").is_ok());
        assert_eq!(server.sessions().waiting, MAX_WAITING_SESSIONS);
        Ok(())
    }

    #[tokio::test]
    async fn ended_session_is_not_recreated() -> Result<()> {
        let server = Server::new(settings(serde_json::json!({}))?);
        let session = server.upsert("gone").map_err(|s| anyhow!("{s}"))?;
        assert!(server.connect("gone", &session));
        assert!(server.push(&session, 3, Bytes::from_static(b"late")).await);
        assert_eq!(server.pending_bytes.load(Ordering::Relaxed), 4);
        server.remove("gone", &session);
        assert_eq!(server.pending_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(server.upsert("gone").err(), Some(StatusCode::GONE));
        assert!(!server.push(&session, 4, Bytes::from_static(b"late")).await);
        let state = server.sessions();
        assert!(state.live.is_empty());
        assert_eq!(state.waiting, 0);
        Ok(())
    }

    #[tokio::test]
    async fn reassembly_overflow_is_an_error_for_the_reader() -> Result<()> {
        let server = Server::new(settings(serde_json::json!({ "sc-max-buffered-posts": 2 }))?);
        let session = server.upsert("a").map_err(|s| anyhow!("{s}"))?;
        assert!(server.push(&session, 0, Bytes::from_static(b"ok")).await);
        assert!(server.push(&session, 2, Bytes::from_static(b"x")).await);
        assert!(server.push(&session, 3, Bytes::from_static(b"x")).await);
        assert!(!server.push(&session, 4, Bytes::from_static(b"x")).await);
        assert_eq!(server.pending_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(session.upload.take(16).await.as_deref(), Some(&b"ok"[..]));
        assert!(
            poll_fn(|cx| session.upload.poll_take(cx, 16))
                .await
                .is_err()
        );

        // The byte budget is shared by all sessions.
        let big = Bytes::from(vec![0u8; MAX_PENDING_BYTES / 2 + 1]);
        let (b, c) = (
            server.upsert("b").map_err(|s| anyhow!("{s}"))?,
            server.upsert("c").map_err(|s| anyhow!("{s}"))?,
        );
        assert!(server.push(&b, 1, big.clone()).await);
        assert!(!server.push(&c, 1, big).await);
        assert_eq!(
            server.pending_bytes.load(Ordering::Relaxed),
            MAX_PENDING_BYTES / 2 + 1
        );
        server.remove("b", &b);
        assert_eq!(server.pending_bytes.load(Ordering::Relaxed), 0);
        Ok(())
    }

    /// Server whose streams are read to the end; the outcome of each is sent
    /// to the returned channel.
    async fn reading_server(
        config: serde_json::Value,
    ) -> Result<(
        u16,
        tokio::sync::mpsc::UnboundedReceiver<io::Result<Vec<u8>>>,
    )> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = Server::new(settings(config)?);
        let on_stream: OnStream = Arc::new(move |mut stream, _| {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let result = stream.read_to_end(&mut data).await;
                let _ = tx.send(result.map(|_| data));
            });
        });
        tokio::spawn(async move {
            while let Ok((stream, source)) = listener.accept().await {
                let (server, on_stream) = (server.clone(), on_stream.clone());
                tokio::spawn(async move {
                    let _ = server.serve(Box::new(stream), source, on_stream).await;
                });
            }
        });
        Ok((port, rx))
    }

    async fn raw_request(port: u16, head: String) -> Result<tokio::net::TcpStream> {
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        tcp.write_all(head.as_bytes()).await?;
        Ok(tcp)
    }

    #[tokio::test]
    async fn aborted_uploads_are_errors_for_the_reader() -> Result<()> {
        use serde_json::json;
        let pad = format!("x_padding={}", "X".repeat(200));
        let (port, mut streams) =
            reading_server(json!({ "path": "/xh", "sc-max-each-post-bytes": 100 })).await?;
        async fn next(
            streams: &mut tokio::sync::mpsc::UnboundedReceiver<io::Result<Vec<u8>>>,
        ) -> Result<io::Result<Vec<u8>>> {
            tokio::time::timeout(Duration::from_secs(10), streams.recv())
                .await
                .context("stream did not end")?
                .context("server gone")
        }

        // stream-up: the request body is cut in the middle of a chunk.
        let _down = raw_request(
            port,
            format!("GET /xh/up?{pad} HTTP/1.1\r\nHost: a\r\n\r\n"),
        )
        .await?;
        let mut up = raw_request(
            port,
            format!(
                "POST /xh/up?{pad} HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n10\r\ncut"
            ),
        )
        .await?;
        up.flush().await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(up);
        let error = next(&mut streams).await?.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{error}");

        // stream-up that ends properly is still a clean end of stream.
        let _down = raw_request(
            port,
            format!("GET /xh/ok?{pad} HTTP/1.1\r\nHost: a\r\n\r\n"),
        )
        .await?;
        let _up = raw_request(
            port,
            format!(
                "POST /xh/ok?{pad} HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                 5\r\nhello\r\n0\r\n\r\n"
            ),
        )
        .await?;
        assert_eq!(next(&mut streams).await??, b"hello");

        // packet-up: an oversized packet leaves a hole in the stream.
        let _down = raw_request(
            port,
            format!("GET /xh/big?{pad} HTTP/1.1\r\nHost: a\r\n\r\n"),
        )
        .await?;
        let mut post = raw_request(
            port,
            format!(
                "POST /xh/big/0?{pad} HTTP/1.1\r\nHost: a\r\nContent-Length: 101\r\n\
                 Connection: close\r\n\r\n{}",
                "y".repeat(101)
            ),
        )
        .await?;
        let mut reply = Vec::new();
        post.read_to_end(&mut reply).await?;
        ensure!(
            reply.starts_with(b"HTTP/1.1 413"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
        assert!(next(&mut streams).await?.is_err());

        // A late packet for the ended session must not bring it back.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut post = raw_request(
            port,
            format!(
                "POST /xh/big/1?{pad} HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\
                 Connection: close\r\n\r\ny"
            ),
        )
        .await?;
        let mut reply = Vec::new();
        post.read_to_end(&mut reply).await?;
        ensure!(
            reply.starts_with(b"HTTP/1.1 410"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
        Ok(())
    }

    /// An HTTP/2 connection that died while idle is replaced by the next open.
    #[tokio::test]
    async fn dead_h2_connection_is_replaced_on_the_next_open() -> Result<()> {
        use serde_json::json;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = Server::new(settings(json!({ "path": "/xh" }))?);
        let on_stream: OnStream = Arc::new(|stream, _| {
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        });
        let connections = Arc::new(Mutex::new(Vec::new()));
        let accepted = connections.clone();
        tokio::spawn(async move {
            while let Ok((stream, source)) = listener.accept().await {
                let (server, on_stream) = (server.clone(), on_stream.clone());
                let task = tokio::spawn(async move {
                    let _ = server.serve(Box::new(stream), source, on_stream).await;
                });
                accepted.lock().unwrap().push(task);
            }
        });
        // One XMUX slot, so every open shares the same connection.
        let config = json!({
            "path": "/xh", "mode": "stream-one", "xmux": { "max-concurrency": 16 }
        });
        let client = Client::new(
            ClientTarget {
                server: "127.0.0.1".into(),
                port,
                settings: settings(config)?,
                tls: None,
                tls_server_name: None,
                http: HttpVersion::H2,
            },
            None,
        );
        let dial: Arc<dyn Dial> = Arc::new(Tcp);
        for round in 0..3 {
            let mut stream = client.open(dial.clone()).await.context("open")?;
            stream.write_all(b"ping").await?;
            let mut got = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut got))
                .await
                .with_context(|| format!("round {round}"))??;
            assert_eq!(&got, b"ping");
            drop(stream);
            assert_eq!(connections.lock().unwrap().len(), round + 1);
            for task in connections.lock().unwrap().iter() {
                task.abort();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }

    #[test]
    fn negotiated_alpn_must_match_the_http_version() {
        assert!(HttpVersion::H2.check_alpn(Some(b"h2")).is_ok());
        assert!(HttpVersion::H2.check_alpn(None).is_ok());
        assert!(HttpVersion::H2.check_alpn(Some(b"http/1.1")).is_err());
        assert!(HttpVersion::H1.check_alpn(Some(b"http/1.1")).is_ok());
        assert!(HttpVersion::H1.check_alpn(Some(b"h2")).is_err());
    }

    async fn serve_with_handle(
        config: serde_json::Value,
        on_stream: OnStream,
    ) -> Result<(u16, Arc<Server>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = Server::new(settings(config)?);
        let runner = server.clone();
        tokio::spawn(async move {
            while let Ok((stream, source)) = listener.accept().await {
                let (runner, on_stream) = (runner.clone(), on_stream.clone());
                tokio::spawn(async move {
                    let _ = runner.serve(Box::new(stream), source, on_stream).await;
                });
            }
        });
        Ok((port, server))
    }

    #[tokio::test]
    async fn rejected_uplinks_do_not_create_waiting_sessions() -> Result<()> {
        use serde_json::json;
        async fn read_head(tcp: &mut tokio::net::TcpStream) -> Result<Vec<u8>> {
            let mut out = Vec::new();
            let mut tmp = [0u8; 512];
            while !out.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tcp.read(&mut tmp).await?;
                ensure!(n > 0, "unexpected EOF reading HTTP response");
                out.extend_from_slice(&tmp[..n]);
            }
            Ok(out)
        }

        let pad = format!("x_padding={}", "X".repeat(200));
        let on_stream: OnStream = Arc::new(|_, _| {});
        let (port, server) =
            serve_with_handle(json!({ "path": "/xh", "mode": "packet-up" }), on_stream).await?;

        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        for i in 0..(MAX_WAITING_SESSIONS / 2) {
            let req =
                format!("POST /xh/mode-{i}?{pad} HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n");
            tcp.write_all(req.as_bytes()).await?;
            let head = read_head(&mut tcp).await?;
            ensure!(
                head.starts_with(b"HTTP/1.1 400"),
                "unexpected status: {}",
                String::from_utf8_lossy(&head)
            );
        }
        for i in 0..(MAX_WAITING_SESSIONS / 2) {
            let req = format!(
                "POST /xh/seq-{i}/nan?{pad} HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nabcd"
            );
            tcp.write_all(req.as_bytes()).await?;
            let head = read_head(&mut tcp).await?;
            ensure!(
                head.starts_with(b"HTTP/1.1 500") || head.starts_with(b"HTTP/1.1 400"),
                "unexpected status: {}",
                String::from_utf8_lossy(&head)
            );
        }

        {
            let state = server.sessions();
            assert_eq!(state.live.len(), 0);
            assert_eq!(state.waiting, 0);
        }

        let valid =
            format!("POST /xh/good/0?{pad} HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nok");
        tcp.write_all(valid.as_bytes()).await?;
        let head = read_head(&mut tcp).await?;
        ensure!(
            head.starts_with(b"HTTP/1.1 200"),
            "valid session blocked: {}",
            String::from_utf8_lossy(&head)
        );
        Ok(())
    }

    #[tokio::test]
    async fn ending_session_stops_open_uplinks() -> Result<()> {
        use serde_json::json;
        let pad = format!("x_padding={}", "X".repeat(200));
        let on_stream: OnStream = Arc::new(|stream, _| {
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        });
        let (port, server) = serve_with_handle(json!({ "path": "/xh" }), on_stream).await?;

        // 1. Both sides disconnect abruptly: live sessions drop to 0.
        let down_both = raw_request(
            port,
            format!("GET /xh/s-both?{pad} HTTP/1.1\r\nHost: a\r\n\r\n"),
        )
        .await?;
        let up_both = raw_request(
            port,
            format!(
                "POST /xh/s-both?{pad} HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                 2\r\nhi\r\n"
            ),
        )
        .await?;
        while !server.sessions().live.contains_key("s-both") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop((down_both, up_both));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !server.sessions().live.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("full disconnect did not reclaim session")?;

        // 2. Download disconnects while stream-up POST remains open and idle.
        let down_su = raw_request(
            port,
            format!("GET /xh/s-stream?{pad} HTTP/1.1\r\nHost: a\r\n\r\n"),
        )
        .await?;
        let mut up_su = raw_request(
            port,
            format!(
                "POST /xh/s-stream?{pad} HTTP/1.1\r\nHost: a\r\nReferer: http://a/?{pad}\r\n\
                 Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"
            ),
        )
        .await?;
        let weak_su = loop {
            if let Some(s) = server.sessions().live.get("s-stream").filter(|s| {
                s.connected.load(Ordering::Relaxed) && s.has_stream.load(Ordering::Relaxed)
            }) {
                break Arc::downgrade(s);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        drop(down_su);
        let mut su_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), up_su.read_to_end(&mut su_resp))
            .await
            .context("stream-up response stayed open after session ended")??;
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak_su.strong_count() != 0 || !server.sessions().live.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("stream-up session reference leaked")?;

        // 3. Download disconnects while a packet-up POST body stopped halfway.
        let down_pkt = raw_request(
            port,
            format!("GET /xh/s-half?{pad} HTTP/1.1\r\nHost: a\r\n\r\n"),
        )
        .await?;
        let _up_pkt = raw_request(
            port,
            format!(
                "POST /xh/s-half/0?{pad} HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n\
                 0123456789"
            ),
        )
        .await?;
        let weak_pkt = loop {
            if let Some(s) = server
                .sessions()
                .live
                .get("s-half")
                .filter(|s| s.connected.load(Ordering::Relaxed))
            {
                break Arc::downgrade(s);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(down_pkt);
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak_pkt.strong_count() != 0 || !server.sessions().live.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("half-sent packet-up request stayed pinned after session ended")?;
        assert_eq!(server.sessions().live.len(), 0);
        assert_eq!(server.sessions().waiting, 0);
        Ok(())
    }

    #[tokio::test]
    async fn uploads_without_a_download_cannot_fill_the_memory() -> Result<()> {
        use serde_json::json;
        const POST: usize = 1_000_000;
        let pad = format!("x_padding={}", "X".repeat(200));
        let on_stream: OnStream = Arc::new(|_, _| {});
        let config = json!({ "path": "/xh", "mode": "packet-up" });
        let (port, _server) = serve_with_handle(config, on_stream).await?;
        let body = Arc::new(vec![b'a'; POST]);
        let mut posts = tokio::task::JoinSet::new();
        // Nobody reads, so the first packet already fills the pipe.
        for seq in 0..MAX_PENDING_BYTES / POST + 4 {
            let (pad, body) = (pad.clone(), body.clone());
            posts.spawn(async move {
                let head = format!(
                    "POST /xh/s/{seq}?{pad} HTTP/1.1\r\nHost: a\r\n\
                     Content-Length: {POST}\r\nConnection: close\r\n\r\n"
                );
                let mut tcp = raw_request(port, head).await?;
                // The server may answer before it has read everything.
                let _ = tcp.write_all(&body).await;
                let mut answer = Vec::new();
                let _ = tcp.read_to_end(&mut answer).await;
                anyhow::Ok(answer.starts_with(b"HTTP/1.1 200"))
            });
        }
        let answers = tokio::time::timeout(Duration::from_secs(10), posts.join_all())
            .await
            .context("the packets are kept without a limit")?;
        for accepted in answers {
            assert!(!accepted?);
        }
        Ok(())
    }

    #[tokio::test]
    async fn server_half_close_allows_client_to_finish_uploading() -> Result<()> {
        use serde_json::json;
        for http in [HttpVersion::H1, HttpVersion::H2] {
            for mode in ["stream-up"] {
                let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
                let on_stream: OnStream = Arc::new(move |mut stream, _| {
                    let done_tx = done_tx.clone();
                    tokio::spawn(async move {
                        let res = async {
                            let mut start = [0; 2];
                            stream.read_exact(&mut start).await?;
                            stream.write_all(b"banner-first").await?;
                            stream.shutdown().await?;
                            let mut tail = vec![0u8; 64 * 1024];
                            stream.read_exact(&mut tail).await?;
                            anyhow::Ok(tail)
                        }
                        .await;
                        drop(stream);
                        let _ = done_tx.send(res);
                    });
                });
                let (port, server) = serve_with_handle(json!({ "path": "/xh" }), on_stream).await?;
                let client = Client::new(
                    ClientTarget {
                        server: "127.0.0.1".into(),
                        port,
                        settings: settings(json!({
                            "path": "/xh",
                            "mode": mode,
                            "sc-min-posts-interval-ms": 0
                        }))?,
                        tls: None,
                        tls_server_name: None,
                        http,
                    },
                    None,
                );
                let mut stream = client.open(Arc::new(Tcp)).await?;
                stream.write_all(b"hi").await?;
                let mut banner = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut banner))
                    .await
                    .with_context(|| format!("{http:?} {mode} read banner"))??;
                assert_eq!(banner, b"banner-first");

                let payload = vec![0x5au8; 64 * 1024];
                stream
                    .write_all(&payload)
                    .await
                    .with_context(|| format!("{http:?} {mode} write tail"))?;
                stream.shutdown().await?;

                let got = tokio::time::timeout(Duration::from_secs(5), done_rx.recv())
                    .await
                    .with_context(|| format!("{http:?} {mode} server recv"))?
                    .context("missing server result")??;
                assert_eq!(got, payload);
                drop(stream);

                tokio::time::timeout(Duration::from_secs(2), async {
                    while !server.sessions().live.is_empty() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .with_context(|| format!("{http:?} {mode} session cleanup"))?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_slow_reader_slows_a_packet_upload_down_without_breaking_it() -> Result<()> {
        use serde_json::json;
        for http in [HttpVersion::H1, HttpVersion::H2] {
            let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
            let on_stream: OnStream = Arc::new(move |mut stream, _| {
                let done_tx = done_tx.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    let mut total = 0;
                    let mut buf = vec![0; 64 * 1024];
                    let result = loop {
                        match stream.read(&mut buf).await {
                            Ok(0) => break Ok(total),
                            Ok(n) => total += n,
                            Err(error) => break Err((total, error)),
                        }
                        if total == 8 << 20 {
                            break Ok(total);
                        }
                    };
                    let _ = done_tx.send(result);
                    std::future::pending::<()>().await;
                });
            });
            let (port, _server) = serve_with_handle(json!({ "path": "/xh" }), on_stream).await?;
            let client = Client::new(
                ClientTarget {
                    server: "127.0.0.1".into(),
                    port,
                    settings: settings(json!({
                        "path": "/xh",
                        "mode": "packet-up",
                        "sc-max-each-post-bytes": 100000,
                        "sc-min-posts-interval-ms": 1
                    }))?,
                    tls: None,
                    tls_server_name: None,
                    http,
                },
                None,
            );
            let mut stream = client.open(Arc::new(Tcp)).await?;
            let sent = stream.write_all(&vec![7; 8 << 20]).await;
            let got = tokio::time::timeout(Duration::from_secs(10), done_rx.recv()).await?;
            sent?;
            assert!(
                matches!(got, Some(Ok(total)) if total == 8 << 20),
                "{http:?} {got:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_client_that_leaves_after_the_answer_ends_its_session() -> Result<()> {
        use serde_json::json;
        for http in [HttpVersion::H1, HttpVersion::H2] {
            for mode in ["packet-up", "stream-up"] {
                // Like a relay: the target has closed, and the rest of the upload is still read.
                let on_stream: OnStream = Arc::new(|mut stream, _| {
                    tokio::spawn(async move {
                        let mut request = [0; 5];
                        stream.read_exact(&mut request).await?;
                        stream.write_all(b"answer").await?;
                        stream.shutdown().await?;
                        let mut rest = Vec::new();
                        stream.read_to_end(&mut rest).await
                    });
                });
                let (port, server) = serve_with_handle(json!({ "path": "/xh" }), on_stream).await?;
                let client = Client::new(
                    ClientTarget {
                        server: "127.0.0.1".into(),
                        port,
                        settings: settings(json!({ "path": "/xh", "mode": mode }))?,
                        tls: None,
                        tls_server_name: None,
                        http,
                    },
                    None,
                );
                let mut stream = client.open(Arc::new(Tcp)).await?;
                stream.write_all(b"hello").await?;
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await?;
                assert_eq!(answer, b"answer");
                drop(stream);
                let ended = tokio::time::timeout(Duration::from_secs(5), async {
                    while !server.sessions().live.is_empty() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await;
                assert!(ended.is_ok(), "{http:?} {mode}");
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn host_matching_accepts_ports_and_ipv6_literals() -> Result<()> {
        use serde_json::json;
        assert_eq!(host_only("x.example"), "x.example");
        assert_eq!(host_only("x.example:8443"), "x.example");
        assert_eq!(host_only("[::1]"), "::1");
        assert_eq!(host_only("[2001:db8::1]:8443"), "2001:db8::1");
        assert_eq!(host_only("::1"), "::1");
        assert_eq!(host_only("2001:db8::1"), "2001:db8::1");

        for http in [HttpVersion::H1, HttpVersion::H2] {
            for host in ["x.example:8443", "[::1]", "[2001:db8::1]:8443"] {
                let cfg = json!({
                    "path": "/xh",
                    "host": host,
                    "mode": "stream-one",
                    "sc-max-each-post-bytes": 30000
                });
                roundtrip(cfg.clone(), cfg, http)
                    .await
                    .with_context(|| format!("{http:?} {host}"))?;
            }
        }

        let (v6_port, _) = echo_server(json!({
            "path": "/xh",
            "host": "[::1]:8443",
            "mode": "stream-one"
        }))
        .await?;
        let mut unbracketed = raw_request(
            v6_port,
            format!(
                "POST /xh/?x_padding={} HTTP/1.1\r\nHost: ::1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
                "X".repeat(200)
            ),
        )
        .await?;
        let mut v6_out = Vec::new();
        unbracketed.read_to_end(&mut v6_out).await?;
        ensure!(
            v6_out.starts_with(b"HTTP/1.1 200") && v6_out.ends_with(b"2\r\nhi\r\n0\r\n\r\n"),
            "unexpected IPv6 response: {}",
            String::from_utf8_lossy(&v6_out)
        );

        let (port, _) = echo_server(json!({
            "path": "/xh",
            "host": "x.example:8443",
            "mode": "packet-up"
        }))
        .await?;
        let mut bad = raw_request(
            port,
            "GET /xh/abc HTTP/1.1\r\nHost: other.example:8443\r\nConnection: close\r\n\r\n".into(),
        )
        .await?;
        let mut out = Vec::new();
        bad.read_to_end(&mut out).await?;
        ensure!(
            out.starts_with(b"HTTP/1.1 404"),
            "unexpected response: {}",
            String::from_utf8_lossy(&out)
        );
        Ok(())
    }

    #[tokio::test]
    async fn cookie_placement_preserves_configured_cookie_headers() -> Result<()> {
        use serde_json::json;
        for http in [HttpVersion::H1, HttpVersion::H2] {
            let cfg = json!({
                "path": "/xh",
                "mode": "packet-up",
                "headers": { "Cookie": "pref=1;lang=en" },
                "session-id-placement": "cookie",
                "session-id-table": "base36",
                "session-id-length": "12-16",
                "seq-placement": "cookie",
                "uplink-data-placement": "cookie",
                "x-padding-obfs-mode": true,
                "x-padding-placement": "cookie",
                "sc-min-posts-interval-ms": 0,
                "sc-max-each-post-bytes": 1024,
                "server-max-header-bytes": 16384
            });
            let seen: Arc<Mutex<Vec<HeaderMap>>> = Arc::new(Mutex::new(Vec::new()));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            let server = Server::new(settings(cfg.clone())?);
            let on_stream: OnStream = Arc::new(|stream, _| {
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(stream);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            });
            let seen_srv = seen.clone();
            tokio::spawn(async move {
                while let Ok((stream, source)) = listener.accept().await {
                    let (server, on_stream, seen_srv) =
                        (server.clone(), on_stream.clone(), seen_srv.clone());
                    tokio::spawn(async move {
                        let mut builder =
                            hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                        builder.http1().max_buf_size(20480);
                        builder.http2().max_header_list_size(20480);
                        let svc = hyper::service::service_fn(|req: Request<Incoming>| {
                            seen_srv.lock().unwrap().push(req.headers().clone());
                            let (server, on_stream) = (server.clone(), on_stream.clone());
                            async move {
                                Ok::<_, Infallible>(server.handle(req, source, on_stream).await)
                            }
                        });
                        let _ = builder.serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            });

            let client = Client::new(
                ClientTarget {
                    server: "127.0.0.1".into(),
                    port,
                    settings: settings(cfg)?,
                    tls: None,
                    tls_server_name: None,
                    http,
                },
                None,
            );
            let mut stream = client.open(Arc::new(Tcp)).await?;
            stream.write_all(b"cookie-echo").await?;
            let mut echoed = [0u8; 11];
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
                .await
                .with_context(|| format!("{http:?} echo"))??;
            assert_eq!(&echoed, b"cookie-echo");
            drop(stream);

            let captured = seen.lock().unwrap().clone();
            assert!(
                captured.len() >= 2,
                "{http:?}: expected download + upload requests"
            );
            for headers in &captured {
                if http == HttpVersion::H1 {
                    assert_eq!(headers.get_all(header::COOKIE).iter().count(), 1);
                }
                assert_eq!(cookie(headers, "pref").as_deref(), Some("1"), "{http:?}");
                assert_eq!(cookie(headers, "lang").as_deref(), Some("en"), "{http:?}");
                assert!(cookie(headers, "x_session").is_some(), "{http:?}");
                assert!(cookie(headers, "x_padding").is_some(), "{http:?}");
            }
        }
        Ok(())
    }
}
