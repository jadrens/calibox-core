use anyhow::{Result, ensure};
use quinn::{
    TransportConfig, VarInt,
    congestion::{BbrConfig, NewRenoConfig},
};
use serde::Deserialize;
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub auth: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTls {
    pub certificates: Vec<Certificate>,
}
#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Certificate {
    pub certificate: Option<Vec<String>>,
    pub key: Option<Vec<String>>,
    pub certificate_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Masquerade {
    #[default]
    #[serde(rename = "404")]
    NotFound,
    #[serde(rename = "string")]
    Text {
        content: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(rename = "status-code")]
        status_code: Option<u16>,
    },
    /// Static file directory served to unauthenticated HTTP/3 requests.
    #[serde(rename = "file", rename_all = "kebab-case")]
    File { dir: PathBuf },
    /// Reverse proxy to an HTTP/1.1 origin, e.g. `http://127.0.0.1:1444`.
    #[serde(rename = "proxy", rename_all = "kebab-case")]
    Proxy {
        url: String,
        #[serde(default)]
        rewrite_host: bool,
        #[serde(default)]
        x_forwarded: bool,
        #[serde(default)]
        insecure: bool,
    },
}
impl Masquerade {
    /// The fixed reply of the `404` and `string` modes.
    pub fn response(&self) -> Result<(http::Response<()>, bytes::Bytes)> {
        let mut response = http::Response::builder();
        let body = match self {
            Self::File { .. } | Self::Proxy { .. } => {
                anyhow::bail!("HY2 file/proxy masquerade has no fixed response")
            }
            Self::NotFound => {
                response = response.status(404);
                bytes::Bytes::new()
            }
            Self::Text {
                content,
                headers,
                status_code,
            } => {
                let status = status_code.unwrap_or(200);
                ensure!(
                    (200..=599).contains(&status) && status != 233,
                    "invalid HY2 HTTP status"
                );
                response = response.status(status);
                for (name, value) in headers {
                    ensure!(
                        !matches!(
                            name.to_ascii_lowercase().as_str(),
                            "connection" | "transfer-encoding" | "content-length"
                        ),
                        "invalid HTTP/3 header"
                    );
                    response = response.header(name, value);
                }
                bytes::Bytes::copy_from_slice(content.as_bytes())
            }
        };
        Ok((response.body(())?, body))
    }
}

#[derive(Clone, Deserialize, Default)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Quic {
    congestion: Option<String>,
    bbr_profile: Option<String>,
    brutal_up: Option<String>,
    brutal_down: Option<String>,
    brutal_disable_loss_compensation: Option<bool>,
    max_idle_timeout: u64,
    keep_alive_period: u64,
    max_incoming_streams: u32,
    init_stream_receive_window: u64,
    max_stream_receive_window: u64,
    init_connection_receive_window: u64,
    max_connection_receive_window: u64,
    disable_path_mtu_discovery: bool,
    disable_gso: bool,
    disable_chrome_parrot: Option<bool>,
}
/// A receive window as advertised in the handshake and as applied afterwards.
/// quic-go grows a window from its initial to its maximum size. Quinn keeps
/// one size, so the maximum takes effect once the handshake is done.
fn window(initial: u64, max: u64) -> Result<(Option<VarInt>, Option<VarInt>)> {
    for size in [initial, max] {
        ensure!(size == 0 || size >= 16384, "invalid QUIC window");
    }
    ensure!(
        initial == 0 || max == 0 || initial <= max,
        "initial QUIC window exceeds the maximum"
    );
    let size = |n: u64| (n != 0).then(|| VarInt::from_u64(n)).transpose();
    Ok((
        size(if initial != 0 { initial } else { max })?,
        size(if max != 0 { max } else { initial })?,
    ))
}

/// Limits raised or lowered on a connection after its handshake.
#[derive(Clone, Copy, Default)]
pub struct Tuning {
    stream_window: Option<VarInt>,
    connection_window: Option<VarInt>,
    streams: Option<VarInt>,
}

impl Tuning {
    pub fn apply(&self, conn: &quinn::Connection) {
        if let Some(size) = self.stream_window {
            conn.set_stream_receive_window(size);
        }
        if let Some(size) = self.connection_window {
            conn.set_receive_window(size);
        }
        if let Some(count) = self.streams {
            conn.set_max_concurrent_bi_streams(count);
        }
    }
}

impl Quic {
    pub fn brutal(&self) -> Result<Option<crate::brutal::Policy>> {
        use crate::brutal::{Policy, bandwidth};
        let mode = self.congestion.as_deref();
        if !matches!(mode, Some("brutal" | "force-brutal")) {
            ensure!(
                self.brutal_up.is_none()
                    && self.brutal_down.is_none()
                    && self.brutal_disable_loss_compensation.is_none(),
                "Brutal settings require congestion: brutal or force-brutal"
            );
            return Ok(None);
        }
        let up = self
            .brutal_up
            .as_deref()
            .map(bandwidth)
            .transpose()?
            .unwrap_or(0);
        let down = self
            .brutal_down
            .as_deref()
            .map(bandwidth)
            .transpose()?
            .unwrap_or(0);
        let force = mode == Some("force-brutal");
        ensure!(
            up > 0 || (down > 0 && !force),
            "force-brutal requires brutal-up, brutal requires at least one rate"
        );
        Ok(Some(Policy {
            up,
            down,
            force,
            compensate: !self.brutal_disable_loss_compensation.unwrap_or(false),
        }))
    }

    pub fn chrome(&self, early: bool) -> bool {
        !early && !self.disable_chrome_parrot.unwrap_or(false)
    }

    fn windows(&self) -> Result<[(Option<VarInt>, Option<VarInt>); 2]> {
        Ok([
            window(
                self.init_stream_receive_window,
                self.max_stream_receive_window,
            )?,
            window(
                self.init_connection_receive_window,
                self.max_connection_receive_window,
            )?,
        ])
    }

    /// What differs from the handshake values. Chrome Parrot fixes those, so
    /// configured windows and stream limit then apply from here.
    pub fn tuning(&self, client: bool, early: bool) -> Result<Tuning> {
        use crate::chrome;
        let chrome = client && self.chrome(early);
        let [stream, connection] = self.windows()?;
        let differs = |(advertised, target): (Option<VarInt>, Option<VarInt>), fixed: u64| {
            let advertised = if chrome {
                VarInt::from_u64(fixed).ok()
            } else {
                advertised
            };
            target.filter(|size| Some(*size) != advertised)
        };
        Ok(Tuning {
            stream_window: differs(stream, chrome::INITIAL_STREAM_RECEIVE_WINDOW),
            connection_window: differs(connection, chrome::INITIAL_CONNECTION_RECEIVE_WINDOW),
            streams: (chrome
                && self.max_incoming_streams != 0
                && u64::from(self.max_incoming_streams) != chrome::MAX_INCOMING_STREAMS)
                .then(|| self.max_incoming_streams.into()),
        })
    }

    /// Chrome Parrot advertises its own idle timeout, part of the fingerprint.
    pub fn idle_timeout_overridden(&self, early: bool) -> bool {
        self.chrome(early)
            && self.max_idle_timeout != 0
            && Duration::from_secs(self.max_idle_timeout) != crate::chrome::MAX_IDLE_TIMEOUT
    }

    pub fn keep_alive_exceeds_chrome_idle(&self, early: bool) -> bool {
        self.chrome(early)
            && self.keep_alive_period != 0
            && Duration::from_secs(self.keep_alive_period) >= crate::chrome::MAX_IDLE_TIMEOUT
    }

    pub fn transport(&self, client: bool, early: bool, obfs: bool) -> Result<Arc<TransportConfig>> {
        use crate::congestion::{BbrProfile, ProfileFactory};
        let mut t = TransportConfig::default();
        ensure!(
            client || self.disable_chrome_parrot != Some(false),
            "Chrome Parrot is client only"
        );
        ensure!(
            self.bbr_profile.is_none() || self.congestion.as_deref() == Some("bbr"),
            "bbr-profile requires congestion: bbr"
        );
        if let Some(policy) = self.brutal()? {
            t.congestion_controller_factory(Arc::new(policy));
        } else {
            match self.congestion.as_deref() {
                Some("reno") => {
                    t.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
                }
                Some("bbr") => {
                    match self.bbr_profile.as_deref().unwrap_or("standard") {
                        "standard" => {
                            t.congestion_controller_factory(Arc::new(BbrConfig::default()))
                        }
                        "aggressive" => t.congestion_controller_factory(Arc::new(ProfileFactory(
                            BbrProfile::Aggressive,
                        ))),
                        "conservative" => t.congestion_controller_factory(Arc::new(
                            ProfileFactory(BbrProfile::Conservative),
                        )),
                        _ => anyhow::bail!("unsupported BBR profile"),
                    };
                }
                None | Some("cubic") => {}
                _ => anyhow::bail!("unsupported QUIC congestion control"),
            }
        }
        let [stream, connection] = self.windows()?;
        if let Some(size) = stream.0 {
            t.stream_receive_window(size);
        }
        if let Some(size) = connection.0 {
            t.receive_window(size);
        }
        if self.max_idle_timeout != 0 {
            ensure!(
                (4..=120).contains(&self.max_idle_timeout),
                "invalid QUIC idle timeout"
            );
            t.max_idle_timeout(Some(Duration::from_secs(self.max_idle_timeout).try_into()?));
        }
        if self.keep_alive_period != 0 {
            ensure!(
                (2..=60).contains(&self.keep_alive_period),
                "invalid QUIC keepalive"
            );
            t.keep_alive_interval(Some(Duration::from_secs(self.keep_alive_period)));
        } else if client {
            t.keep_alive_interval(Some(Duration::from_secs(10)));
        }
        if self.max_incoming_streams != 0 {
            ensure!(
                (8..=1 << 30).contains(&self.max_incoming_streams),
                "invalid QUIC stream count"
            );
            t.max_concurrent_bidi_streams(self.max_incoming_streams.into());
        }
        if self.disable_path_mtu_discovery {
            t.mtu_discovery_config(None);
        } else if obfs {
            // Keep the obfuscated datagram within what the plain one may use.
            let mut mtu = quinn::MtuDiscoveryConfig::default();
            mtu.upper_bound(1452 - crate::obfs::SALT_LEN as u16);
            t.mtu_discovery_config(Some(mtu));
        }
        t.enable_segmentation_offload(!self.disable_gso);
        if client && self.chrome(early) {
            crate::chrome::configure(&mut t)?;
        }
        Ok(Arc::new(t))
    }
}
