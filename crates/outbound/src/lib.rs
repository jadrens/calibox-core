use anyhow::{Result, bail, ensure};
pub use calibox_direct_lab::{
    ClientHelloLayout, ClientHelloSplitPosition, DirectLab, DirectLabDialer, DirectLabOptions,
    DirectLabTcpStream, HttpCrlfPrefixOptions, HttpHostEvasionMode, HttpHostEvasionOptions,
    MAX_HTTP_HEADER_LEN, MAX_SYN_BAIT_LEN, OobSendFn, QuicCryptoBogusFrameOptions,
    QuicCryptoSplitOptions, QuicTransformAssociation, QuicTransformConfig, SplitPoint,
    SynBaitOptions, SynBaitPayload, TcpOobOptions, TcpPipelineConfig, TcpSplitOptions,
    TlsRecordClientHelloSplitOptions, TlsRecordSplitStream, apply_http_crlf_prefix,
    apply_http_host_evasion, decrypt_quic_initial, find_http_host_range, is_http_request,
    is_http_request_prefix, resolve_tcp_cut_points, syn_bait, transform_http_request,
    transform_quic_initial_datagram,
};
use calibox_transport::{
    Flow, Handler, Stream,
    net::{HappyEyeballs, TcpCongestion, TcpCongestionConfig},
};
use serde::{Deserialize, Deserializer, de::Error as _};
use std::{sync::Arc, time::Duration};
use tokio::net::{TcpStream, UdpSocket};

fn enabled() -> bool {
    true
}

fn default_try_delay_ms() -> u64 {
    250
}

fn default_interleave() -> usize {
    1
}

fn default_max_concurrent_try() -> usize {
    4
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HappyEyeballsOptions {
    #[serde(default = "enabled")]
    pub enable: bool,
    #[serde(default = "default_try_delay_ms")]
    pub try_delay_ms: u64,
    #[serde(default)]
    #[serde(rename = "enable-prioritize-ipv6")]
    pub prioritize_ipv6: Option<bool>,
    #[serde(default = "default_interleave")]
    pub interleave: usize,
    #[serde(default = "default_max_concurrent_try")]
    pub max_concurrent_try: usize,
}

impl Default for HappyEyeballsOptions {
    fn default() -> Self {
        Self {
            enable: true,
            try_delay_ms: default_try_delay_ms(),
            prioritize_ipv6: None,
            interleave: default_interleave(),
            max_concurrent_try: default_max_concurrent_try(),
        }
    }
}

/// Validated while decoding, so a decoded node never holds a bad value.
fn deserialize_tcp_congestion<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<TcpCongestion>, D::Error> {
    TcpCongestionConfig::deserialize(deserializer)?
        .resolve()
        .map_err(D::Error::custom)
}

/// Congestion control for the calibox -> target leg of one direct outbound.
#[derive(Clone, Debug)]
pub struct DirectCongestion {
    cc: TcpCongestion,
    /// Separates this node's path history from other nodes.
    scope: u64,
}

impl DirectCongestion {
    /// Keeps the path history of the node `name` across reloads and restarts.
    pub fn with_name(mut self, name: &str) -> Self {
        self.scope = calibox_transport::net::congestion_scope("outbound", name);
        self
    }

    pub fn apply(&self, socket: &TcpStream) -> Option<&'static str> {
        calibox_transport::net::apply_tcp_congestion(socket, &self.cc, self.scope)
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DirectOptions {
    #[serde(default, rename = "enable-tfo")]
    pub tfo: bool,
    #[serde(default)]
    pub happy_eyeballs: HappyEyeballsOptions,
    /// `None` keeps the system default.
    #[serde(default, deserialize_with = "deserialize_tcp_congestion")]
    pub tcp_congestion: Option<TcpCongestion>,
}

impl DirectOptions {
    pub fn validate(&self) -> Result<()> {
        if self.happy_eyeballs.enable {
            ensure!(
                (10..=5000).contains(&self.happy_eyeballs.try_delay_ms),
                "happy-eyeballs.try-delay-ms must be between 10 and 5000"
            );
            ensure!(
                (1..=8).contains(&self.happy_eyeballs.interleave),
                "happy-eyeballs.interleave must be between 1 and 8"
            );
            ensure!(
                (1..=16).contains(&self.happy_eyeballs.max_concurrent_try),
                "happy-eyeballs.max-concurrent-try must be between 1 and 16"
            );
        }
        Ok(())
    }

    pub fn congestion(&self) -> Option<DirectCongestion> {
        self.tcp_congestion.clone().map(|cc| DirectCongestion {
            cc,
            scope: rand::random(),
        })
    }

    pub fn happy_eyeballs(&self) -> Option<HappyEyeballs> {
        self.happy_eyeballs.enable.then(|| HappyEyeballs {
            try_delay: Duration::from_millis(self.happy_eyeballs.try_delay_ms),
            prioritize_ipv6: self.happy_eyeballs.prioritize_ipv6,
            interleave: self.happy_eyeballs.interleave,
            max_concurrent_try: self.happy_eyeballs.max_concurrent_try,
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectOptions {}

pub struct Reject;

#[async_trait::async_trait]
impl Handler for Reject {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        bail!("route rejected")
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        bail!("route rejected")
    }
}

pub fn node_bind_options(node: &calibox_config::Node) -> calibox_transport::net::BindOptions {
    let (ipv4, ipv6) = node
        .bind_address
        .map(|b| (b.ipv4, b.ipv6))
        .unwrap_or((None, None));
    calibox_transport::net::BindOptions::default()
        .with_interface(node.interface_name.as_deref())
        .with_ips(ipv4, ipv6)
        .with_routing_mark(node.routing_mark)
}

pub struct Direct {
    resolver: calibox_dns::Resolver,
    options: DirectOptions,
    happy_eyeballs: Option<HappyEyeballs>,
    congestion: Option<DirectCongestion>,
    bind: calibox_transport::net::BindOptions,
}

impl Direct {
    pub fn new(resolver: calibox_dns::Resolver) -> Self {
        Self::with_options(resolver, DirectOptions::default())
    }

    pub fn with_options(resolver: calibox_dns::Resolver, options: DirectOptions) -> Self {
        Self::with_options_and_bind(
            resolver,
            options,
            calibox_transport::net::BindOptions::default(),
        )
    }

    pub fn with_options_and_bind(
        resolver: calibox_dns::Resolver,
        options: DirectOptions,
        bind: calibox_transport::net::BindOptions,
    ) -> Self {
        let happy_eyeballs = options.happy_eyeballs();
        let congestion = options.congestion();
        Self {
            resolver,
            options,
            happy_eyeballs,
            congestion,
            bind,
        }
    }

    /// Keeps the path history of the node `name` across reloads and restarts.
    pub fn with_name(mut self, name: &str) -> Self {
        self.congestion = self.congestion.map(|c| c.with_name(name));
        self
    }
}

fn order_udp_addresses(
    addresses: &[std::net::SocketAddr],
    happy_eyeballs: Option<&HappyEyeballs>,
) -> Vec<std::net::SocketAddr> {
    match happy_eyeballs {
        Some(he) if addresses.len() > 1 => calibox_transport::net::interleave_addresses(
            addresses,
            he.prioritize_ipv6,
            he.interleave,
        ),
        _ => addresses.to_vec(),
    }
}

#[async_trait::async_trait]
impl Handler for Direct {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addresses = self.resolver.direct_addresses(&flow.host, flow.port).await?;
        let socket = calibox_transport::net::connect_addresses_with_bind(
            addresses.as_slice(),
            self.options.tfo,
            self.happy_eyeballs.as_ref(),
            &self.bind,
        )
        .await?;
        if let Some(congestion) = &self.congestion {
            congestion.apply(&socket);
        }
        Ok(Box::new(socket))
    }
    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        let addresses = self.resolver.direct_addresses(&flow.host, flow.port).await?;
        let addresses = self.bind.filter_addresses(addresses.as_slice())?;
        let addresses = order_udp_addresses(addresses.as_slice(), self.happy_eyeballs.as_ref());
        let mut last_error = None;
        for addr in addresses {
            let socket = match calibox_transport::net::udp_socket_with_bind(
                addr.is_ipv4(),
                &self.bind,
            )
            .and_then(UdpSocket::from_std)
            {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            if let Err(error) = socket.connect(addr).await {
                last_error = Some(error);
                continue;
            }
            return Ok(Some(Box::new(calibox_transport::udp::Connected(socket))));
        }
        match last_error {
            Some(error) => Err(error.into()),
            None => bail!("no resolved UDP address for {}", flow.host),
        }
    }
}

pub fn build(node: &calibox_config::Node) -> Result<Arc<dyn Handler>> {
    anyhow::ensure!(
        node.dialer_proxy.is_none(),
        "dialer-proxy needs a resolved graph"
    );
    build_with_dialer(node, None)
}

pub fn build_with_dialer(
    node: &calibox_config::Node,
    dialer: Option<calibox_transport::Dialer>,
) -> Result<Arc<dyn Handler>> {
    build_with_resolver(node, dialer, None)
}

fn map_adtp_perf(perf: calibox_config::ResolvedPerf) -> calibox_adtp::AdtpPerf {
    let profile = match perf.profile {
        calibox_config::PerfProfile::LowMem
        | calibox_config::PerfProfile::LowCompute
        | calibox_config::PerfProfile::ClientLite
        | calibox_config::PerfProfile::ServerLite => calibox_adtp::PerfProfile::LowMemory,
        calibox_config::PerfProfile::Client
        | calibox_config::PerfProfile::Server
        | calibox_config::PerfProfile::Dynamic => calibox_adtp::PerfProfile::Balanced,
        calibox_config::PerfProfile::ClientHeavy
        | calibox_config::PerfProfile::ServerHeavy
        | calibox_config::PerfProfile::MaxThroughput => calibox_adtp::PerfProfile::MaxThroughput,
    };
    let mut adtp_perf = calibox_adtp::AdtpPerf::from_profile(profile);
    adtp_perf.gf256_fec = match perf.gf256_fec {
        calibox_config::ResolvedSimd::Scalar => calibox_adtp::SimdMode::Scalar,
        calibox_config::ResolvedSimd::Simd => calibox_adtp::SimdMode::Simd,
    };
    adtp_perf.checksum = match perf.checksum {
        calibox_config::ResolvedSimd::Scalar => calibox_adtp::SimdMode::Scalar,
        calibox_config::ResolvedSimd::Simd => calibox_adtp::SimdMode::Simd,
    };
    adtp_perf.conn_window = perf.adtp_conn_window_bytes;
    adtp_perf.stream_window = perf.adtp_stream_window_bytes;
    adtp_perf.fec_max_window = perf.adtp_fec_max_window;
    adtp_perf.replay_window_packets = perf.adtp_replay_window;
    adtp_perf.slab_pool_bytes = perf.adtp_slab_pool_bytes;
    adtp_perf
}

pub fn build_with_resolver(
    node: &calibox_config::Node,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
) -> Result<Arc<dyn Handler>> {
    build_with_perf(
        node,
        dialer,
        resolver,
        calibox_config::PerfConfig::default().resolve(),
    )
}

pub fn build_with_perf(
    node: &calibox_config::Node,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    perf: calibox_config::ResolvedPerf,
) -> Result<Arc<dyn Handler>> {
    if node.uses_adtp_transport() {
        ensure!(
            dialer.is_none(),
            "ADTP outbound {} does not support dialer-proxy",
            node.name
        );
    }
    let bind = node_bind_options(node);
    if let Some(iface) = bind.interface.as_deref() {
        calibox_transport::net::validate_interface_name(iface)?;
    }
    let salamander_simd = perf.salamander_xor == calibox_config::ResolvedSimd::Simd;
    let adtp_perf = map_adtp_perf(perf);
    match node.kind.as_str() {
        "http" | "https" | "socks5" => Ok(Arc::new(
            calibox_proxy::Outbound::new(node.decode()?)?
                .with_resolver(resolver)
                .with_bind(bind)
                .with_dialer(dialer),
        )),
        "ss" | "ss2022" => calibox_ss::outbound_with_options(
            &node.kind,
            node.decode()?,
            dialer,
            resolver,
            Some(adtp_perf),
            bind,
        ),
        "hy2" => {
            let proxy: calibox_hy2::Proxy = node.decode()?;
            Ok(Arc::new(
                calibox_hy2::Outbound::new(proxy.with_salamander_simd(salamander_simd))?
                    .with_resolver(resolver)
                    .with_bind(bind)
                    .with_dialer(dialer)?,
            ))
        }
        "tsubasa" => {
            ensure!(
                dialer.is_none(),
                "tsubasa outbound {} does not support dialer-proxy",
                node.name
            );
            Ok(Arc::new(
                calibox_tsubasa::Outbound::new(node.decode()?)?
                    .with_resolver(resolver)
                    .with_bind(bind),
            ))
        }
        "wireguard" => {
            let tcp_buffer = calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes) as usize;
            Ok(Arc::new(
                calibox_wireguard::Outbound::new(node.decode()?, tcp_buffer)?
                    .with_resolver(resolver)
                    .with_bind(bind)
                    .with_dialer(dialer),
            ))
        }
        "tailscale" => {
            let tcp_buffer = calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes) as usize;
            Ok(Arc::new(
                calibox_tailscale::Outbound::new(node.decode()?, tcp_buffer)?
                    .with_resolver(resolver)
                    .with_bind(bind)
                    .with_dialer(dialer),
            ))
        }
        "vless" => Ok(Arc::new(
            calibox_dirtls::Outbound::new_with_perf(node.decode()?, Some(adtp_perf))?
                .with_name(&node.name)
                .with_resolver(resolver)
                .with_bind(bind)?
                .with_dialer(dialer),
        )),
        other => bail!("unknown outbound type {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_options_defaults_and_validation() {
        let def = DirectOptions::default();
        assert!(!def.tfo);
        assert!(def.happy_eyeballs.enable);
        assert_eq!(def.happy_eyeballs.try_delay_ms, 250);
        assert_eq!(def.happy_eyeballs.interleave, 1);
        assert_eq!(def.happy_eyeballs.max_concurrent_try, 4);
        assert!(def.validate().is_ok());

        let custom = DirectOptions {
            tfo: true,
            happy_eyeballs: HappyEyeballsOptions {
                enable: true,
                try_delay_ms: 150,
                prioritize_ipv6: Some(false),
                interleave: 2,
                max_concurrent_try: 6,
            },
            ..Default::default()
        };
        custom.validate().unwrap();
        let he = custom.happy_eyeballs().unwrap();
        assert_eq!(he.try_delay, Duration::from_millis(150));
        assert_eq!(he.prioritize_ipv6, Some(false));
        assert_eq!(he.interleave, 2);
        assert_eq!(he.max_concurrent_try, 6);

        let bad_delay = DirectOptions {
            tfo: false,
            happy_eyeballs: HappyEyeballsOptions {
                try_delay_ms: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(bad_delay.validate().is_err());

        let disabled = DirectOptions {
            tfo: false,
            happy_eyeballs: HappyEyeballsOptions {
                enable: false,
                try_delay_ms: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(disabled.validate().is_ok());
        assert!(disabled.happy_eyeballs().is_none());
    }

    #[test]
    fn direct_tcp_congestion_is_optional_and_validated_while_decoding() {
        use calibox_transport::net::{BbrProfile, CcImpl};
        let parse = |json: &str| serde_json::from_str::<DirectOptions>(json);

        assert!(parse("{}").unwrap().congestion().is_none());
        let system = parse(r#"{"tcp-congestion":{"algorithm":"system"}}"#).unwrap();
        assert!(system.congestion().is_none());

        let bbr = parse(
            r#"{"tcp-congestion":{"algorithm":"bbr","bbr-profile":"aggressive","bbr-overrides":{"warm-cwnd-cap":768}}}"#,
        )
        .unwrap();
        let Some(TcpCongestion::Bbr {
            profile,
            overrides,
            warm_start,
            prefer,
        }) = &bbr.tcp_congestion
        else {
            panic!("expected BBR")
        };
        assert_eq!(*profile, BbrProfile::Aggressive);
        assert_eq!((overrides.mask, overrides.values[15]), (1 << 15, 768));
        assert!(*warm_start);
        assert_eq!(*prefer, CcImpl::Ebpf);
        // Each node keeps its own path history, also after a restart.
        let scope = |name| bbr.congestion().unwrap().with_name(name).scope;
        assert_eq!(scope("a"), scope("a"));
        assert_ne!(scope("a"), scope("b"));

        for bad in [
            r#"{"tcp-congestion":{"algorithm":"brutal"}}"#,
            r#"{"tcp-congestion":{"brutal-rate":"10 Mbps"}}"#,
            r#"{"tcp-congestion":{"algorithm":"system","warm-start":true}}"#,
            r#"{"tcp-congestion":{"next-bbr-profile":"insane"}}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn udp_address_ordering_respects_happy_eyeballs_prioritize_ipv6() {
        let v6: std::net::SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let v4: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();

        let prefer_v4 = HappyEyeballs {
            prioritize_ipv6: Some(false),
            ..Default::default()
        };
        assert_eq!(order_udp_addresses(&[v6, v4], Some(&prefer_v4)), vec![v4, v6]);

        let prefer_v6 = HappyEyeballs {
            prioritize_ipv6: Some(true),
            ..Default::default()
        };
        assert_eq!(order_udp_addresses(&[v4, v6], Some(&prefer_v6)), vec![v6, v4]);

        assert_eq!(order_udp_addresses(&[v6, v4], None), vec![v6, v4]);
    }

    #[test]
    fn map_adtp_perf_propagates_global_tuning_and_preserves_node_overrides() {
        let cfg = calibox_config::PerfConfig {
            profile: calibox_config::PerfProfile::Client,
            adtp_conn_window_kb: calibox_config::ProfileOr::Set(8192),
            adtp_stream_window_kb: calibox_config::ProfileOr::Set(2048),
            adtp_fec_max_window: calibox_config::ProfileOr::Set(48),
            adtp_replay_window: calibox_config::ProfileOr::Set(4096),
            adtp_slab_pool_kb: calibox_config::ProfileOr::Set(1024),
            ..Default::default()
        };
        let resolved = cfg.resolve();
        let global_adtp = map_adtp_perf(resolved);
        assert_eq!(global_adtp.conn_window, 8192 * 1024);
        assert_eq!(global_adtp.stream_window, 2048 * 1024);
        assert_eq!(global_adtp.fec_max_window, 48);
        assert_eq!(global_adtp.replay_window_packets, 4096);
        assert_eq!(global_adtp.slab_pool_bytes, 1024 * 1024);

        // Node omitting perf inherits all global ADTP tuning parameters.
        let mut inherited = calibox_adtp::AdtpPerf::default();
        inherited.inherit_defaults_from(global_adtp);
        assert_eq!(inherited, global_adtp);

        // Node explicitly overriding stream-window keeps its override while inheriting global conn-window.
        let parsed = calibox_config::Config::parse(
            std::path::Path::new("test.yaml"),
            r#"
inbounds:
  - { name: in, type: socks5, listen: '127.0.0.1:1080' }
outbounds:
  - name: custom
    type: vless
    stream-window: 524288
route:
  - MATCH,DIRECT
"#,
        )
        .unwrap();
        let mut partial: calibox_adtp::AdtpPerf = parsed.outbounds[0].decode().unwrap();
        partial.inherit_defaults_from(global_adtp);
        assert_eq!(partial.conn_window, 8192 * 1024);
        assert_eq!(partial.stream_window, 524288);
        assert_eq!(partial.fec_max_window, 48);
    }
}
