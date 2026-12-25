use anyhow::{Result, ensure};
use quinn::{
    TransportConfig, VarInt,
    congestion::{CubicConfig, NewRenoConfig},
};
use serde::Deserialize;
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub auth: String,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ServerTls {
    pub certs: Vec<Certificate>,
    pub alpn: Option<Vec<String>>,
    pub client_ca_file: Option<PathBuf>,
    pub client_ca: Option<Vec<String>>,
}
#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Certificate {
    pub cert: Option<Vec<String>>,
    pub key: Option<Vec<String>>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub server_names: Option<Vec<String>>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ClientTls {
    pub server_name: Option<String>,
    /// Custom ALPN protocol list; defaults to `["h3"]`.
    pub alpn: Option<Vec<String>>,
    /// Accept any certificate chain and name. Off unless set.
    #[serde(default, rename = "disable-cert-verify")]
    pub skip_cert_verify: bool,
    /// PEM trust bundle, replacing the built-in public roots.
    pub ca_file: Option<PathBuf>,
    pub ca: Option<Vec<String>>,
    /// SHA-256 of the server's leaf certificate, checked in addition.
    pub pin_sha256: Option<String>,
    pub client_cert_file: Option<PathBuf>,
    pub client_key_file: Option<PathBuf>,
    pub client_cert: Option<Vec<String>>,
    pub client_key: Option<Vec<String>>,
    /// Base64-encoded TLS ECHConfigList for Encrypted Client Hello.
    pub ech_config: Option<String>,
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
        #[serde(default, rename = "enable-rewrite-host")]
        rewrite_host: bool,
        #[serde(default, rename = "enable-x-forwarded")]
        x_forwarded: bool,
        #[serde(default, rename = "disable-cert-verify")]
        insecure: bool,
    },
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptySecurityConfig {}

#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum InboundSecurity {
    None {
        #[serde(default)]
        config: EmptySecurityConfig,
    },
    Obfs {
        config: crate::obfs::Obfs,
    },
    Masque {
        #[serde(default)]
        config: Masquerade,
    },
}

impl Default for InboundSecurity {
    fn default() -> Self {
        Self::None {
            config: EmptySecurityConfig {},
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum OutboundSecurity {
    None {
        #[serde(default)]
        config: EmptySecurityConfig,
    },
    Obfs {
        config: crate::obfs::Obfs,
    },
}

impl Default for OutboundSecurity {
    fn default() -> Self {
        Self::None {
            config: EmptySecurityConfig {},
        }
    }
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
struct Brutal {
    up: Option<String>,
    down: Option<String>,
    disable_loss_compensation: Option<bool>,
}

#[derive(Clone, Deserialize, Default)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Quic {
    pub enable_zero_rtt: bool,
    /// Ports to hop between, such as `20000-20100,443`. The server listens on them too.
    pub hop_ports: Option<String>,
    /// Seconds between hops, 30 unless set. Only for clients.
    pub hop_interval: Option<u64>,
    congestion: Option<String>,
    bbr_profile: Option<String>,
    brutal: Option<Brutal>,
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
    cwnd: u64,
    udp_mtu: u16,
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
        let mode = self.congestion.as_deref().unwrap_or("bbr");
        if !matches!(mode, "brutal" | "force-brutal") {
            ensure!(
                self.brutal.is_none(),
                "quic.brutal requires congestion: brutal or force-brutal"
            );
            return Ok(None);
        }
        let brutal = self.brutal.as_ref();
        let up = brutal
            .and_then(|b| b.up.as_deref())
            .map(bandwidth)
            .transpose()?
            .unwrap_or(0);
        let down = brutal
            .and_then(|b| b.down.as_deref())
            .map(bandwidth)
            .transpose()?
            .unwrap_or(0);
        let force = mode == "force-brutal";
        ensure!(
            up > 0 || (down > 0 && !force),
            "force-brutal requires brutal.up, brutal requires at least one rate"
        );
        Ok(Some(Policy {
            up,
            down,
            force,
            compensate: !brutal
                .and_then(|b| b.disable_loss_compensation)
                .unwrap_or(false),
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
        use calibox_chrome_quic as chrome_quic;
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
            stream_window: differs(stream, chrome_quic::INITIAL_STREAM_RECEIVE_WINDOW),
            connection_window: differs(connection, chrome_quic::INITIAL_CONNECTION_RECEIVE_WINDOW),
            streams: (chrome
                && self.max_incoming_streams != 0
                && u64::from(self.max_incoming_streams) != chrome_quic::MAX_INCOMING_STREAMS)
                .then(|| self.max_incoming_streams.into()),
        })
    }

    /// Chrome Parrot advertises its own idle timeout, part of the fingerprint.
    pub fn idle_timeout_overridden(&self, early: bool) -> bool {
        self.chrome(early)
            && self.max_idle_timeout != 0
            && Duration::from_secs(self.max_idle_timeout) != calibox_chrome_quic::MAX_IDLE_TIMEOUT
    }

    pub fn keep_alive_exceeds_chrome_idle(&self, early: bool) -> bool {
        self.chrome(early)
            && self.keep_alive_period != 0
            && Duration::from_secs(self.keep_alive_period) >= calibox_chrome_quic::MAX_IDLE_TIMEOUT
    }

    pub fn transport(
        &self,
        client: bool,
        early: bool,
        obfs: Option<Option<u16>>,
    ) -> Result<Arc<TransportConfig>> {
        use crate::congestion::{BbrProfile, ProfileFactory};
        let mut t = TransportConfig::default();
        let mode = self.congestion.as_deref().unwrap_or("bbr");
        ensure!(
            client || self.disable_chrome_parrot != Some(false),
            "Chrome Parrot is client only"
        );
        ensure!(
            self.bbr_profile.is_none() || mode == "bbr",
            "bbr-profile requires congestion: bbr"
        );
        if self.cwnd != 0 {
            ensure!((4..=20000).contains(&self.cwnd), "invalid QUIC cwnd");
        }
        let max_quic_mtu: u16 = match obfs {
            Some(max_pkt) => max_pkt
                .unwrap_or(1452)
                .saturating_sub(crate::obfs::SALT_LEN as u16)
                .min(1452 - crate::obfs::SALT_LEN as u16),
            None => 1452,
        };
        if self.udp_mtu != 0 {
            ensure!(
                (1200..=max_quic_mtu).contains(&self.udp_mtu),
                "invalid QUIC udp-mtu"
            );
        }
        let initial_mtu = if self.udp_mtu != 0 {
            u64::from(self.udp_mtu)
        } else {
            1200
        };
        let cwnd_bytes = self.cwnd * initial_mtu.min(1280);
        let cwnd_packets = (self.cwnd != 0)
            .then(|| i64::try_from(self.cwnd))
            .transpose()?;
        if let Some(policy) = self.brutal()? {
            ensure!(
                self.cwnd == 0,
                "cannot set cwnd with brutal congestion control"
            );
            t.congestion_controller_factory(Arc::new(policy));
        } else {
            match mode {
                "reno" => {
                    let mut reno = NewRenoConfig::default();
                    if self.cwnd != 0 {
                        reno.initial_window(cwnd_bytes);
                    }
                    t.congestion_controller_factory(Arc::new(reno));
                }
                "bbr" => {
                    let profile = match self.bbr_profile.as_deref().unwrap_or("standard") {
                        "standard" => BbrProfile::Standard,
                        "aggressive" => BbrProfile::Aggressive,
                        "conservative" => BbrProfile::Conservative,
                        _ => anyhow::bail!("unsupported BBR profile"),
                    };
                    t.congestion_controller_factory(Arc::new(ProfileFactory(
                        profile,
                        cwnd_packets,
                    )));
                }
                "cubic" => {
                    let mut cubic = CubicConfig::default();
                    if self.cwnd != 0 {
                        cubic.initial_window(cwnd_bytes);
                    }
                    t.congestion_controller_factory(Arc::new(cubic));
                }
                _ => anyhow::bail!("unsupported QUIC congestion control"),
            }
        }
        const DEFAULT_STREAM_RWND: u64 = 8 * 1024 * 1024;
        const DEFAULT_CONN_RWND: u64 = 20 * 1024 * 1024;
        let [stream, connection] = self.windows()?;
        let chrome = client && self.chrome(early);
        if let Some(size) = stream.0 {
            t.stream_receive_window(size);
        } else if !chrome {
            t.stream_receive_window(
                VarInt::from_u64(DEFAULT_STREAM_RWND).expect("valid stream window"),
            );
        }
        if let Some(size) = connection.0 {
            t.receive_window(size);
        } else if !chrome {
            t.receive_window(VarInt::from_u64(DEFAULT_CONN_RWND).expect("valid conn window"));
        }
        let target_send_window = connection
            .1
            .or(connection.0)
            .map(u64::from)
            .unwrap_or(DEFAULT_CONN_RWND)
            .max(DEFAULT_CONN_RWND);
        t.send_window(target_send_window);
        t.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        t.datagram_send_buffer_size(4 * 1024 * 1024);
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
        }
        if self.max_incoming_streams != 0 {
            ensure!(
                (8..=1 << 30).contains(&self.max_incoming_streams),
                "invalid QUIC stream count"
            );
            t.max_concurrent_bidi_streams(self.max_incoming_streams.into());
        }
        t.enable_segmentation_offload(!self.disable_gso && obfs.is_none());
        if chrome {
            calibox_chrome_quic::configure(&mut t)?;
        }
        if self.udp_mtu != 0 {
            t.initial_mtu(self.udp_mtu);
            if chrome {
                t.min_mtu(self.udp_mtu.min(calibox_chrome_quic::INITIAL_PACKET_SIZE));
            }
            if self.disable_path_mtu_discovery {
                t.mtu_discovery_config(None);
            } else {
                let mut mtu = quinn::MtuDiscoveryConfig::default();
                mtu.upper_bound(self.udp_mtu);
                t.mtu_discovery_config(Some(mtu));
            }
        } else {
            if chrome && max_quic_mtu < calibox_chrome_quic::INITIAL_PACKET_SIZE {
                t.initial_mtu(max_quic_mtu).min_mtu(max_quic_mtu);
            }
            if self.disable_path_mtu_discovery {
                t.mtu_discovery_config(None);
            } else if obfs.is_some() {
                // Keep the obfuscated datagram within what the plain one may use.
                let mut mtu = quinn::MtuDiscoveryConfig::default();
                mtu.upper_bound(max_quic_mtu);
                t.mtu_discovery_config(Some(mtu));
            }
        }
        Ok(Arc::new(t))
    }
}
