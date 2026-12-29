mod carrier;
mod perf;
mod protocol;
mod psk;
mod startup;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::time::Duration;

use calibox_transport::ftcp::{FtcpMode, FtcpModes};
use serde::{Deserialize, Serialize};

use crate::error::{AdtpError, Result};

pub use calibox_cover_site::HttpTargetConfig;
pub use carrier::{
    CarrierKind, CarrierOptions, DriverType, EbpfObject, Fingerprint, HopPorts, TunIpCidr,
};
pub use perf::{AdtpPerf, PerfProfile, SimdMode};
pub use protocol::{
    AdtpMode, CcAlgo, CipherSuite, CongestionConfig, FecConfig, FecPolicy, MtuConfig,
};
pub use startup::{Startup, StartupOverrides};

use carrier::validate_disguise_cipher;
use psk::{deserialize_opt_psk, deserialize_psks};

/// ADTP client configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct ClientConfig {
    pub server_addr: SocketAddr,
    pub bind_addr: Option<SocketAddr>,
    #[serde(default, deserialize_with = "deserialize_opt_psk")]
    pub psk: Option<[u8; 32]>,
    #[serde(skip)]
    pub carrier: CarrierKind,
    #[serde(skip)]
    pub bind: calibox_transport::net::BindOptions,
    /// Server name an observer sees in the ClientHello of `adtp-udp-quic` or `adtp-ftcp-tls`.
    pub sni: Option<String>,
    /// Who writes the first packets of `adtp-udp-quic`.
    pub fingerprint: Fingerprint,
    /// Send lost segments of `adtp-ftcp-tls` again, as TCP does. The server follows the client.
    pub fill_holes: bool,
    /// Password of `adtp-udp-obfs`, the same on both ends.
    pub obfs_password: Option<String>,
    /// The ways to make Fake-TCP that `adtp-ftcp` or `adtp-ftcp-tls` may use, tried in this order.
    pub ftcp_mode: FtcpModes,
    pub driver_type: DriverType,
    pub driver_iface: Option<String>,
    pub ebpf_object: EbpfObject,
    pub tun_name: Option<String>,
    pub tun_ip: Option<TunIpCidr>,
    /// TCP Fast Open for `adtp-ftcp`. Needed on both ends.
    #[serde(deserialize_with = "calibox_transport::net::deserialize_tfo_switch")]
    pub tfo: bool,
    pub send_earlydata: Option<bool>,
    pub cipher: CipherSuite,
    /// Transport mode (`fec` default, `retransmit` explicit zero-FEC path).
    pub mode: AdtpMode,
    /// How often repairs may fail to do at once, in FEC mode: 1 % at 0, a tenth of that at -25
    /// and ten times that at 25. For datagrams and for the end of what streams send.
    pub dial: i8,
    /// Local startup policy for new connections.
    pub startup: Startup,
    #[serde(skip_serializing_if = "StartupOverrides::is_empty")]
    pub startup_overrides: StartupOverrides,
    pub fec: FecConfig,
    pub congestion: CongestionConfig,
    /// Sending ceiling in wire bytes/sec, shared by every connection (`0`: none).
    pub max_rate_bps: u64,
    pub mtu: MtuConfig,
    pub perf: AdtpPerf,
    pub max_streams: u64,
    pub keepalive_interval_sec: u16,
    pub idle_timeout_sec: u16,
    pub handshake_timeout_ms: u64,
    pub max_pool_connections: usize,
    /// Concurrent local carrier sockets per connection (`1..=8`, default `1`).
    /// Supported on both `adtp-udp` and `adtp-ftcp` carriers.
    pub sockets: u8,
    /// Optional port-hopping rotation interval in seconds (`0` disables, or `5..=3600`).
    /// Opens and validates a fresh local socket (and destination port when `hop-ports` is set)
    /// before retiring the oldest active path.
    pub hop_interval_sec: u16,
    /// Optional destination port list/ranges on `server-addr` IP for port-hopping
    /// (e.g. `"8443,20000-20100"`). Requires `hop-interval-sec >= 5` or `sockets > 1`.
    pub hop_ports: Option<String>,
    /// Maximum number of per-IP historical path profiles cached in memory (`0` disables).
    pub path_cache_capacity: usize,
    /// FEC profile TTL in seconds. Retransmit peaks only expire by capacity.
    pub path_cache_ttl_secs: u64,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: "127.0.0.1:443".parse().unwrap(),
            bind_addr: None,
            psk: None,
            carrier: CarrierKind::Udp,
            bind: calibox_transport::net::BindOptions::default(),
            sni: None,
            fingerprint: Fingerprint::Basic,
            fill_holes: false,
            obfs_password: None,
            ftcp_mode: FtcpModes::Auto,
            driver_type: DriverType::Default,
            driver_iface: None,
            ebpf_object: EbpfObject::BuiltIn,
            tun_name: None,
            tun_ip: None,
            tfo: false,
            send_earlydata: None,
            cipher: CipherSuite::None,
            mode: AdtpMode::Fec,
            dial: 0,
            startup: Startup::Normal,
            startup_overrides: StartupOverrides::default(),
            fec: FecConfig::default(),
            congestion: CongestionConfig::default(),
            max_rate_bps: 0,
            mtu: MtuConfig::default(),
            perf: AdtpPerf::default(),
            max_streams: 256,
            keepalive_interval_sec: 15,
            idle_timeout_sec: 120,
            handshake_timeout_ms: 5_000,
            max_pool_connections: 1,
            sockets: 1,
            hop_interval_sec: 0,
            hop_ports: None,
            path_cache_capacity: crate::path_cache::DEFAULT_PATH_CACHE_CAPACITY,
            path_cache_ttl_secs: crate::path_cache::DEFAULT_PATH_CACHE_TTL_SECS,
        }
    }
}

impl ClientConfig {
    /// Whether early data is on. On `adtp-udp-quic` and `adtp-ftcp-tls` it changes what
    /// the connection looks like, so it is off there unless asked for.
    pub fn zero_rtt(&self) -> bool {
        self.send_earlydata.unwrap_or(!matches!(
            self.carrier,
            CarrierKind::UdpQuic | CarrierKind::FtcpTls
        ))
    }

    /// Whether `interface-name` applies.
    pub fn supports_interface_name(&self) -> bool {
        supports_interface_name(self.carrier, &self.ftcp_mode)
    }

    pub fn carrier_options(&self) -> CarrierOptions {
        CarrierOptions {
            sni: self.sni.clone(),
            target: None,
            own_cover: false,
            zero_rtt: self.zero_rtt(),
            fingerprint: self.fingerprint,
            fill_holes: self.fill_holes,
            psks: self.psk.into_iter().collect(),
            replay_window_ms: 30_000,
            replay_cache_capacity: 65_536,
            handshake_timeout_ms: self.handshake_timeout_ms,
            obfs_password: self.obfs_password.clone(),
            ftcp_mode: self.ftcp_mode.clone(),
            driver_type: self.driver_type,
            driver_iface: self.driver_iface.clone(),
            ebpf_object: self.ebpf_object.clone(),
            tun_name: self.tun_name.clone(),
            tun_ip: self.tun_ip,
            tfo: self.tfo,
            allow_udp_fallback: false,
            bind: self.bind.clone(),
        }
    }

    pub fn keepalive_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.keepalive_interval_sec))
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.idle_timeout_sec))
    }

    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.handshake_timeout_ms)
    }

    pub fn validate(&self) -> Result<()> {
        self.carrier_options().validate_for_carrier(self.carrier)?;
        validate_disguise_cipher(self.carrier, self.cipher)?;
        if self.carrier == CarrierKind::UdpQuic && self.sni.is_none() {
            return Err(AdtpError::InvalidConfig(
                "adtp-udp-quic transport requires sni".into(),
            ));
        }
        if self.carrier == CarrierKind::FtcpTls && self.sni.is_none() {
            return Err(AdtpError::InvalidConfig(
                "adtp-ftcp-tls transport requires sni".into(),
            ));
        }
        if let Some(psk) = self.psk {
            if psk == [0u8; 32] {
                return Err(AdtpError::InvalidConfig("psk must not be all zeros".into()));
            }
        } else if !self.cipher.is_none() {
            return Err(AdtpError::InvalidConfig(
                "encrypted cipher requires a non-empty psk".into(),
            ));
        }
        if !(-100..=100).contains(&self.dial) {
            return Err(AdtpError::InvalidConfig(
                "dial must be in -100..=100".into(),
            ));
        }
        if self.mode == AdtpMode::Retransmit && self.dial != 0 {
            return Err(AdtpError::InvalidConfig(
                "dial is only supported in fec mode".into(),
            ));
        }
        if self.mode == AdtpMode::Fec && self.congestion != CongestionConfig::default() {
            return Err(AdtpError::InvalidConfig(
                "congestion is only supported in retransmit mode".into(),
            ));
        }
        self.fec.validate()?;
        self.congestion.validate()?;
        validate_max_rate(self.max_rate_bps)?;
        self.startup.validate(self.congestion)?;
        self.startup_overrides
            .validate(self.startup, Some(self.mode), self.congestion)?;
        self.mtu.validate()?;
        self.perf.validate()?;
        if self.max_streams == 0 {
            return Err(AdtpError::InvalidConfig(
                "max_streams must be at least 1".into(),
            ));
        }
        if !(5..=120).contains(&self.keepalive_interval_sec) {
            return Err(AdtpError::InvalidConfig(
                "keepalive_interval_sec must be in 5..=120".into(),
            ));
        }
        if self.idle_timeout_sec < self.keepalive_interval_sec {
            return Err(AdtpError::InvalidConfig(
                "idle_timeout_sec must be >= keepalive_interval_sec".into(),
            ));
        }
        if self.handshake_timeout_ms < 100 {
            return Err(AdtpError::InvalidConfig(
                "handshake_timeout_ms must be >= 100".into(),
            ));
        }
        if self.max_pool_connections == 0 {
            return Err(AdtpError::InvalidConfig(
                "max_pool_connections must be >= 1".into(),
            ));
        }
        if !(1..=8).contains(&self.sockets) {
            return Err(AdtpError::InvalidConfig("sockets must be in 1..=8".into()));
        }
        if self.hop_interval_sec != 0 && !(5..=3600).contains(&self.hop_interval_sec) {
            return Err(AdtpError::InvalidConfig(
                "hop_interval_sec must be 0 or in 5..=3600".into(),
            ));
        }
        if let Some(ref spec) = self.hop_ports {
            let _ = HopPorts::parse(spec)?;
            if self.hop_interval_sec == 0 && self.sockets <= 1 {
                return Err(AdtpError::InvalidConfig(
                    "hop_ports requires hop_interval_sec >= 5 or sockets > 1".into(),
                ));
            }
        }
        if self.sockets > 1 || self.hop_interval_sec > 0 {
            if self.bind_addr.is_some_and(|a| a.port() != 0) {
                return Err(AdtpError::InvalidConfig(
                    "sockets > 1 or hop_interval_sec > 0 requires an ephemeral bind_addr port (0 or omitted)".into(),
                ));
            }
            if self.tun_name.is_some() || self.tun_ip.is_some() {
                return Err(AdtpError::InvalidConfig(
                    "sockets > 1 or hop_interval_sec > 0 requires automatic tun-name and tun-ip"
                        .into(),
                ));
            }
        }
        Ok(())
    }
}

/// The other Fake-TCP modes name their device in `driver-iface` and `tun-name`.
fn supports_interface_name(carrier: CarrierKind, modes: &FtcpModes) -> bool {
    !carrier.is_fake_tcp() || modes.contains(FtcpMode::Raw)
}

/// Below the 500 MB/s from which the sender no longer paces, or the ceiling would not hold.
fn validate_max_rate(bps: u64) -> Result<()> {
    if bps != 0 && !(16_384..=400_000_000).contains(&bps) {
        return Err(AdtpError::InvalidConfig(
            "max_rate_bps must be 0 or in 16384..=400000000".into(),
        ));
    }
    Ok(())
}

/// ADTP server configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    /// Optional authorized PSKs (multi-user O(1) lookup by `psk_id`).
    /// Required when `cipher != CipherSuite::None`; optional (handshake MAC auth) when `cipher == CipherSuite::None`.
    #[serde(default, deserialize_with = "deserialize_psks")]
    pub psks: Vec<[u8; 32]>,
    #[serde(skip)]
    pub carrier: CarrierKind,
    #[serde(skip)]
    pub bind: calibox_transport::net::BindOptions,
    /// Site that `adtp-udp-quic` or `adtp-ftcp-tls` shows to everyone who is not one of
    /// our clients, as `host:port` or a local port. Required on `adtp-ftcp-tls` unless `http-target` is set.
    pub target: Option<String>,
    /// Serve strangers with our own certificate and an HTTP origin instead of `target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_target: Option<HttpTargetConfig>,
    /// Password of `adtp-udp-obfs`, the same on both ends.
    pub obfs_password: Option<String>,
    /// The ways to make Fake-TCP that `adtp-ftcp` or `adtp-ftcp-tls` may use, tried in this order.
    pub ftcp_mode: FtcpModes,
    pub driver_type: DriverType,
    pub driver_iface: Option<String>,
    pub ebpf_object: EbpfObject,
    pub tun_name: Option<String>,
    pub tun_ip: Option<TunIpCidr>,
    /// TCP Fast Open for `adtp-ftcp`. Needed on both ends.
    #[serde(deserialize_with = "calibox_transport::net::deserialize_tfo_switch")]
    pub tfo: bool,
    /// Accept plain `adtp-udp` packets alongside `ftcp-mode: driver` on the same UDP port.
    pub allow_udp_fallback: bool,
    pub allow_zero_rtt: bool,
    pub replay_window_ms: u64,
    pub replay_cache_capacity: usize,
    pub cipher: CipherSuite,
    /// The client decides on `mode` and `dial`. These are accepted so that both ends can have
    /// the same options.
    pub mode: AdtpMode,
    pub dial: i8,
    /// Local startup policy for new connections.
    pub startup: Startup,
    #[serde(skip_serializing_if = "StartupOverrides::is_empty")]
    pub startup_overrides: StartupOverrides,
    pub fec: FecConfig,
    pub congestion: CongestionConfig,
    /// Sending ceiling in wire bytes/sec, shared by every connection (`0`: none).
    pub max_rate_bps: u64,
    pub mtu: MtuConfig,
    pub perf: AdtpPerf,
    pub max_streams: u64,
    pub keepalive_interval_sec: u16,
    pub idle_timeout_sec: u16,
    /// Maximum concurrent validated paths allowed per client connection (`1..=8`, default `8`).
    pub max_paths: u8,
    /// Maximum number of per-IP historical path profiles cached in memory (`0` disables).
    pub path_cache_capacity: usize,
    /// FEC profile TTL in seconds. Retransmit peaks only expire by capacity.
    pub path_cache_ttl_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:443".parse().unwrap(),
            psks: Vec::new(),
            carrier: CarrierKind::Udp,
            bind: calibox_transport::net::BindOptions::default(),
            target: None,
            http_target: None,
            obfs_password: None,
            ftcp_mode: FtcpModes::Auto,
            driver_type: DriverType::Default,
            driver_iface: None,
            ebpf_object: EbpfObject::BuiltIn,
            tun_name: None,
            tun_ip: None,
            tfo: false,
            allow_udp_fallback: false,
            allow_zero_rtt: true,
            replay_window_ms: 30_000,
            replay_cache_capacity: 65_536,
            cipher: CipherSuite::None,
            mode: AdtpMode::Fec,
            dial: 0,
            startup: Startup::Normal,
            startup_overrides: StartupOverrides::default(),
            fec: FecConfig::default(),
            congestion: CongestionConfig::default(),
            max_rate_bps: 0,
            mtu: MtuConfig::default(),
            perf: AdtpPerf::default(),
            max_streams: 256,
            keepalive_interval_sec: 15,
            idle_timeout_sec: 120,
            max_paths: 8,
            path_cache_capacity: crate::path_cache::DEFAULT_PATH_CACHE_CAPACITY,
            path_cache_ttl_secs: crate::path_cache::DEFAULT_PATH_CACHE_TTL_SECS,
        }
    }
}

impl ServerConfig {
    /// Whether `interface-name` applies.
    pub fn supports_interface_name(&self) -> bool {
        supports_interface_name(self.carrier, &self.ftcp_mode)
    }

    pub fn carrier_options(&self) -> CarrierOptions {
        CarrierOptions {
            sni: None,
            target: self.target.clone(),
            own_cover: self.http_target.is_some(),
            zero_rtt: false,
            fingerprint: Fingerprint::Basic,
            fill_holes: false,
            psks: self.psks.clone(),
            replay_window_ms: self.replay_window_ms,
            replay_cache_capacity: self.replay_cache_capacity,
            handshake_timeout_ms: 5_000,
            obfs_password: self.obfs_password.clone(),
            ftcp_mode: self.ftcp_mode.clone(),
            driver_type: self.driver_type,
            driver_iface: self.driver_iface.clone(),
            ebpf_object: self.ebpf_object.clone(),
            tun_name: self.tun_name.clone(),
            tun_ip: self.tun_ip,
            tfo: self.tfo,
            allow_udp_fallback: self.allow_udp_fallback,
            bind: self.bind.clone(),
        }
    }

    pub fn keepalive_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.keepalive_interval_sec))
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.idle_timeout_sec))
    }

    pub fn validate(&self) -> Result<()> {
        self.carrier_options().validate_for_carrier(self.carrier)?;
        validate_disguise_cipher(self.carrier, self.cipher)?;
        if self.target.is_some() && self.http_target.is_some() {
            return Err(AdtpError::InvalidConfig(
                "transport.config.target and transport.config.http-target are mutually exclusive"
                    .into(),
            ));
        }
        if let Some(http) = &self.http_target {
            if !matches!(self.carrier, CarrierKind::UdpQuic | CarrierKind::FtcpTls) {
                return Err(AdtpError::InvalidConfig(
                    "http-target is only valid on adtp-udp-quic or adtp-ftcp-tls transport".into(),
                ));
            }
            http.clone()
                .build_with_label(0, "transport.config.http-target")
                .map_err(|e| AdtpError::InvalidConfig(format!("{e:#}")))?;
        }
        if self.carrier == CarrierKind::FtcpTls {
            if !cfg!(target_os = "linux") {
                return Err(AdtpError::InvalidConfig(
                    "adtp-ftcp-tls server is only supported on Linux".into(),
                ));
            }
            if self.target.is_none() && self.http_target.is_none() {
                return Err(AdtpError::InvalidConfig(
                    "adtp-ftcp-tls server requires target or http-target".into(),
                ));
            }
            if let Some(raw_target) = &self.target
                && let Some(parsed) = crate::carrier::quic::Target::parse(raw_target)
                && target_loops_to_listener(&parsed, self.listen_addr)
            {
                return Err(AdtpError::InvalidConfig(
                    "adtp-ftcp-tls target points back to listen_addr (self-loop)".into(),
                ));
            }
            if !matches!(self.ftcp_mode, FtcpModes::Auto) && !self.ftcp_mode.is_only(FtcpMode::Raw)
            {
                return Err(AdtpError::InvalidConfig(
                    "adtp-ftcp-tls server only supports ftcp-mode: raw".into(),
                ));
            }
            if self.driver_type != DriverType::Default
                || self.driver_iface.is_some()
                || !self.ebpf_object.is_built_in()
                || self.tun_name.is_some()
                || self.tun_ip.is_some()
            {
                return Err(AdtpError::InvalidConfig(
                    "driver and tun options are not supported on adtp-ftcp-tls server (only ftcp-mode: raw)"
                        .into(),
                ));
            }
        }
        if !self.cipher.is_none() && self.psks.is_empty() {
            return Err(AdtpError::InvalidConfig(
                "server requires at least one PSK for encrypted cipher".into(),
            ));
        }
        if self.psks.contains(&[0u8; 32]) {
            return Err(AdtpError::InvalidConfig(
                "server psks must not contain an all-zero key".into(),
            ));
        }
        if self.replay_window_ms == 0 || self.replay_window_ms > 300_000 {
            return Err(AdtpError::InvalidConfig(
                "replay_window_ms must be in 1..=300000".into(),
            ));
        }
        if self.replay_cache_capacity < 16 {
            return Err(AdtpError::InvalidConfig(
                "replay_cache_capacity must be at least 16".into(),
            ));
        }
        if !(-100..=100).contains(&self.dial) {
            return Err(AdtpError::InvalidConfig(
                "dial must be in -100..=100".into(),
            ));
        }
        if self.mode == AdtpMode::Retransmit && self.dial != 0 {
            return Err(AdtpError::InvalidConfig(
                "dial is only supported in fec mode".into(),
            ));
        }
        self.fec.validate()?;
        self.congestion.validate()?;
        validate_max_rate(self.max_rate_bps)?;
        self.startup.validate(self.congestion)?;
        self.startup_overrides
            .validate(self.startup, None, self.congestion)?;
        self.mtu.validate()?;
        self.perf.validate()?;
        if self.max_streams == 0 {
            return Err(AdtpError::InvalidConfig(
                "max_streams must be at least 1".into(),
            ));
        }
        if !(5..=120).contains(&self.keepalive_interval_sec) {
            return Err(AdtpError::InvalidConfig(
                "keepalive_interval_sec must be in 5..=120".into(),
            ));
        }
        if self.idle_timeout_sec < self.keepalive_interval_sec {
            return Err(AdtpError::InvalidConfig(
                "idle_timeout_sec must be >= keepalive_interval_sec".into(),
            ));
        }
        if !(1..=8).contains(&self.max_paths) {
            return Err(AdtpError::InvalidConfig(
                "max_paths must be in 1..=8".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn target_loops_to_listener(
    target: &crate::carrier::quic::Target,
    listen_addr: SocketAddr,
) -> bool {
    if listen_addr.port() == 0 || target.port() != listen_addr.port() {
        return false;
    }
    if let Ok(ip) = target.host().parse::<std::net::IpAddr>() {
        return crate::carrier::quic::is_listener(SocketAddr::new(ip, target.port()), listen_addr);
    }
    if target.host().eq_ignore_ascii_case("localhost") {
        let v4 = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), target.port());
        let v6 = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), target.port());
        return crate::carrier::quic::is_listener(v4, listen_addr)
            || crate::carrier::quic::is_listener(v6, listen_addr);
    }
    false
}
