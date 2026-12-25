use anyhow::{Result, bail, ensure};
pub use calibox_direct_lab::{
    ClientHelloLayout, ClientHelloSplitPosition, DirectLab, DirectLabOptions, DirectLabTcpStream,
    HttpCrlfPrefixOptions, HttpHostEvasionMode, HttpHostEvasionOptions, MAX_HTTP_HEADER_LEN,
    MAX_SYN_BAIT_LEN, OobSendFn, QuicCryptoBogusFrameOptions, QuicCryptoSplitOptions,
    QuicTransformAssociation, QuicTransformConfig, SplitPoint, SynBaitOptions, SynBaitPayload,
    TcpOobOptions, TcpPipelineConfig, TcpSplitOptions, TlsRecordClientHelloSplitOptions,
    TlsRecordSplitStream, apply_http_crlf_prefix, apply_http_host_evasion, decrypt_quic_initial,
    find_http_host_range, is_http_request, is_http_request_prefix, resolve_tcp_cut_points,
    syn_bait, transform_http_request, transform_quic_initial_datagram,
};
use calibox_transport::{
    ConnectOptions, Dialer, Flow, Handler, Stream, Upstream,
    net::{BindOptions, Congestion, HappyEyeballsOptions, HostResolver, deserialize_congestion},
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DirectOptions {
    #[serde(default, rename = "enable-tfo")]
    pub tfo: bool,
    #[serde(default)]
    pub happy_eyeballs: HappyEyeballsOptions,
    /// `None` keeps the system default.
    #[serde(default, deserialize_with = "deserialize_congestion")]
    pub tcp_congestion: Option<Congestion>,
}

impl DirectOptions {
    pub fn validate(&self) -> Result<()> {
        self.happy_eyeballs.validate()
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
    upstream: Upstream,
    options: ConnectOptions,
}

impl Direct {
    pub fn new(name: &str, options: DirectOptions, upstream: Upstream) -> Self {
        let congestion = options.tcp_congestion;
        Self {
            upstream,
            options: ConnectOptions {
                tfo: options.tfo,
                happy_eyeballs: options.happy_eyeballs.resolve(),
                congestion: congestion.map(|c| c.with_name("outbound", name)),
                ..Default::default()
            },
        }
    }
}

#[async_trait::async_trait]
impl Handler for Direct {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let (host, port) = (flow.target.host.text(), flow.target.port);
        self.upstream.tcp(&host, port, &self.options).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        let (host, port) = (flow.target.host.text(), flow.target.port);
        let socket = self.upstream.udp(&host, port, &self.options).await?;
        Ok(Some(socket))
    }
}

/// A `direct` or `direct-lab` node. `dns` is what the clients use, if this node serves them.
pub fn build_direct(
    node: &calibox_config::Node,
    mut upstream: Upstream,
    dns: Option<&calibox_dns::Resolver>,
) -> Result<Arc<dyn Handler>> {
    upstream.bind = checked_bind_options(node)?;
    Ok(match node.kind.as_str() {
        "direct" => {
            let options: DirectOptions = node.decode()?;
            options.validate()?;
            Arc::new(Direct::new(&node.name, options, upstream))
        }
        "direct-lab" => {
            let options: DirectLabOptions = node.decode()?;
            options.validate()?;
            Arc::new(DirectLab::new(&node.name, options, upstream).with_dns(dns.cloned()))
        }
        other => bail!("{other} is not a direct outbound"),
    })
}

fn checked_bind_options(node: &calibox_config::Node) -> Result<BindOptions> {
    let bind = node_bind_options(node);
    if let Some(iface) = bind.interface.as_deref() {
        calibox_transport::net::validate_interface_name(iface)?;
    }
    Ok(bind)
}

pub fn build(node: &calibox_config::Node) -> Result<Arc<dyn Handler>> {
    anyhow::ensure!(
        node.dialer_proxy.is_none(),
        "dialer-proxy needs a resolved graph"
    );
    let perf = calibox_config::PerfConfig::default().resolve();
    build_with_perf(node, None, None, perf)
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

pub fn build_with_perf(
    node: &calibox_config::Node,
    dialer: Option<Dialer>,
    resolver: Option<Arc<HostResolver>>,
    perf: calibox_config::ResolvedPerf,
) -> Result<Arc<dyn Handler>> {
    if node.uses_adtp_transport() {
        ensure!(
            dialer.is_none(),
            "ADTP outbound {} does not support dialer-proxy",
            node.name
        );
    }
    let upstream = Upstream {
        dialer,
        resolver,
        bind: checked_bind_options(node)?,
        ..Default::default()
    };
    let salamander_simd = perf.salamander_xor == calibox_config::ResolvedSimd::Simd;
    let adtp_perf = map_adtp_perf(perf);
    match node.kind.as_str() {
        "http" | "https" | "socks5" => Ok(Arc::new(
            calibox_proxy::Outbound::new(node.decode()?)?.with_upstream(upstream),
        )),
        "ss" | "ss2022" => {
            calibox_ss::outbound_with(&node.kind, node.decode()?, upstream, Some(adtp_perf))
        }
        "hy2" => {
            let proxy: calibox_hy2::Proxy = node.decode()?;
            Ok(Arc::new(
                calibox_hy2::Outbound::new(proxy.with_salamander_simd(salamander_simd))?
                    .with_upstream(upstream)?,
            ))
        }
        "wireguard" => {
            let tcp_buffer = calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes) as usize;
            Ok(Arc::new(
                calibox_wireguard::Outbound::new(node.decode()?, tcp_buffer)?
                    .with_upstream(upstream),
            ))
        }
        "tailscale" => {
            let tcp_buffer = calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes) as usize;
            Ok(Arc::new(
                calibox_tailscale::Outbound::new(node.decode()?, tcp_buffer)?
                    .with_upstream(upstream),
            ))
        }
        "vless" => Ok(Arc::new(
            calibox_dirtls::Outbound::new_with_perf(node.decode()?, Some(adtp_perf))?
                .with_name(&node.name)
                .with_upstream(upstream)?,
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
        let he = custom.happy_eyeballs.resolve().unwrap();
        assert_eq!(he.try_delay, std::time::Duration::from_millis(150));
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
        assert!(disabled.happy_eyeballs.resolve().is_none());
    }

    #[test]
    fn direct_tcp_congestion_is_optional_and_validated_while_decoding() {
        use calibox_transport::net::{BbrProfile, CcImpl, TcpCongestion};
        let parse = |json: &str| serde_json::from_str::<DirectOptions>(json);

        assert!(parse("{}").unwrap().tcp_congestion.is_none());
        let system = parse(r#"{"tcp-congestion":{"algorithm":"system"}}"#).unwrap();
        assert!(system.tcp_congestion.is_none());

        let bbr = parse(
            r#"{"tcp-congestion":{"algorithm":"bbr","bbr-profile":"aggressive","bbr-overrides":{"warm-cwnd-cap":768}}}"#,
        )
        .unwrap();
        let Some(TcpCongestion::Bbr {
            profile,
            overrides,
            warm_start,
            prefer,
        }) = bbr.tcp_congestion.as_ref().map(|c| &c.algorithm)
        else {
            panic!("expected BBR")
        };
        assert_eq!(*profile, BbrProfile::Aggressive);
        assert_eq!((overrides.mask, overrides.values[15]), (1 << 15, 768));
        assert!(*warm_start);
        assert_eq!(*prefer, CcImpl::Ebpf);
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
