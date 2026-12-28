use anyhow::{Result, bail, ensure};
use calibox_config::{Node, ResolvedPerf, ResolvedSimd};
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
    net::{
        BindOptions, Congestion, HappyEyeballsOptions, HostResolver, Tfo, deserialize_congestion,
    },
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DirectOptions {
    #[serde(default, rename = "tfo")]
    pub tfo: Tfo,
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

pub fn node_bind_options(node: &Node) -> calibox_transport::net::BindOptions {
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
        self.upstream.tcp_target(&flow.target, &self.options).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        let socket = self
            .upstream
            .udp_target(&flow.target, &self.options)
            .await?;
        Ok(Some(socket))
    }
}

/// A `direct` or `direct-lab` node. `dns` is what the clients use, if this node serves them.
pub fn build_direct(
    node: &Node,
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

fn checked_bind_options(node: &Node) -> Result<BindOptions> {
    let bind = node_bind_options(node);
    if let Some(iface) = bind.interface.as_deref() {
        calibox_transport::net::validate_interface_name(iface)?;
    }
    Ok(bind)
}

pub fn build(node: &Node) -> Result<Arc<dyn Handler>> {
    anyhow::ensure!(
        node.dialer_proxy.is_none(),
        "dialer-proxy needs a resolved graph"
    );
    let perf = calibox_config::PerfConfig::default().resolve();
    build_with_perf(node, None, None, perf)
}

/// Any other protocol. A new one needs a row in `calibox_config::PROTOCOLS`, a function here and a
/// line in this `match`.
pub fn build_with_perf(
    node: &Node,
    dialer: Option<Dialer>,
    resolver: Option<Arc<HostResolver>>,
    perf: ResolvedPerf,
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
    match node.kind.as_str() {
        "http" | "https" | "socks5" => proxy(node, upstream),
        "ss" | "ss2022" => shadowsocks(node, upstream, perf),
        "vless" => vless(node, upstream, perf),
        "lfp" => lfp(node, upstream, perf),
        "hy2" => hy2(node, upstream, perf),
        "tuic" => tuic(node, upstream),
        "anytls" => anytls(node, upstream),
        "naive" => naive(node, upstream),
        "sudoku" => sudoku(node, upstream),
        #[cfg(feature = "tsubasa")]
        "tsubasa" => tsubasa(node, upstream),
        "wireguard" => wireguard(node, upstream, perf),
        "tailscale" => tailscale(node, upstream, perf),
        other => bail!("unknown outbound type {other}"),
    }
}

fn proxy(node: &Node, upstream: Upstream) -> Result<Arc<dyn Handler>> {
    let outbound = calibox_proxy::Outbound::new(node.decode()?)?;
    Ok(Arc::new(outbound.with_upstream(upstream)))
}

fn shadowsocks(node: &Node, upstream: Upstream, perf: ResolvedPerf) -> Result<Arc<dyn Handler>> {
    let perf = calibox_link::adtp::perf(perf);
    let config = node.decode::<calibox_ss::Proxy>()?.with_name(&node.name);
    calibox_ss::outbound_with(&node.kind, config, upstream, Some(perf))
}

fn vless(node: &Node, upstream: Upstream, perf: ResolvedPerf) -> Result<Arc<dyn Handler>> {
    let perf = calibox_link::adtp::perf(perf);
    let outbound = calibox_dirtls::Outbound::new_with_perf(node.decode()?, Some(perf))?;
    let outbound = outbound.with_name(&node.name).with_upstream(upstream)?;
    Ok(Arc::new(outbound))
}

fn lfp(node: &Node, upstream: Upstream, perf: ResolvedPerf) -> Result<Arc<dyn Handler>> {
    let buffer = calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes) as usize;
    let perf = calibox_link::adtp::perf(perf);
    let config = node.decode()?;
    let outbound = calibox_lfp::Outbound::new(&node.name, config, upstream, buffer, Some(perf))?;
    Ok(Arc::new(outbound))
}

fn hy2(node: &Node, upstream: Upstream, perf: ResolvedPerf) -> Result<Arc<dyn Handler>> {
    let config: calibox_hy2::Proxy = node.decode()?;
    let config = config.with_salamander_simd(perf.salamander_xor == ResolvedSimd::Simd);
    let outbound = calibox_hy2::Outbound::new(config)?;
    Ok(Arc::new(outbound.with_upstream(upstream)?))
}

fn anytls(node: &Node, upstream: Upstream) -> Result<Arc<dyn Handler>> {
    let outbound = calibox_anytls::Outbound::new(node.decode()?)?
        .with_name(&node.name)
        .with_upstream(upstream)?;
    Ok(Arc::new(outbound))
}

fn naive(node: &Node, upstream: Upstream) -> Result<Arc<dyn Handler>> {
    let outbound = calibox_naive::Outbound::new(node.decode()?)?
        .with_name(&node.name)
        .with_upstream(upstream)?;
    Ok(Arc::new(outbound))
}

fn sudoku(node: &Node, upstream: Upstream) -> Result<Arc<dyn Handler>> {
    let outbound = calibox_sudoku::Outbound::new(node.decode()?)?
        .with_name(&node.name)
        .with_upstream(upstream)?;
    Ok(Arc::new(outbound))
}

fn tuic(node: &Node, upstream: Upstream) -> Result<Arc<dyn Handler>> {
    let outbound = calibox_tuic::Outbound::new(node.decode()?)?.with_upstream(upstream)?;
    Ok(Arc::new(outbound))
}

#[cfg(feature = "tsubasa")]
fn tsubasa(node: &Node, upstream: Upstream) -> Result<Arc<dyn Handler>> {
    let outbound = calibox_tsubasa::Outbound::new(node.decode()?)?;
    Ok(Arc::new(outbound.with_upstream(upstream)?))
}

fn wireguard(node: &Node, upstream: Upstream, perf: ResolvedPerf) -> Result<Arc<dyn Handler>> {
    let tcp_buffer = calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes) as usize;
    let outbound = calibox_wireguard::Outbound::new(node.decode()?, tcp_buffer)?;
    Ok(Arc::new(outbound.with_upstream(upstream)))
}

fn tailscale(node: &Node, upstream: Upstream, perf: ResolvedPerf) -> Result<Arc<dyn Handler>> {
    let tcp_buffer = calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes) as usize;
    let outbound = calibox_tailscale::Outbound::new(node.decode()?, tcp_buffer)?;
    Ok(Arc::new(outbound.with_upstream(upstream)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use calibox_transport::net::IpVersion;

    #[test]
    fn direct_options_defaults_and_validation() {
        let def = DirectOptions::default();
        assert_eq!(def.tfo, Tfo::Off);
        assert!(def.happy_eyeballs.enable);
        assert_eq!(def.happy_eyeballs.try_delay_ms, 250);
        assert_eq!(def.happy_eyeballs.interleave, 1);
        assert_eq!(def.happy_eyeballs.max_concurrent_try, 4);
        assert!(def.validate().is_ok());

        let custom = DirectOptions {
            tfo: Tfo::Auto,
            happy_eyeballs: HappyEyeballsOptions {
                enable: true,
                try_delay_ms: 150,
                ipver_prefer: Some(IpVersion::Ipv4),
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
            tfo: Tfo::Off,
            happy_eyeballs: HappyEyeballsOptions {
                try_delay_ms: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(bad_delay.validate().is_err());

        let disabled = DirectOptions {
            tfo: Tfo::Off,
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
}
