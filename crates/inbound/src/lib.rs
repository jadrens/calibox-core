pub mod tproxy;

use anyhow::{Result, bail};
use calibox_transport::{Handler, Ingress, Tagged};
use std::{net::SocketAddr, sync::Arc};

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

enum Protocol {
    Proxy(calibox_proxy::Inbound),
    Tproxy(tproxy::Config),
    Hy2(Box<calibox_hy2::Inbound>),
    Tsubasa(Box<calibox_tsubasa::Inbound>),
    Shadowsocks(String, calibox_ss::Inbound, calibox_adtp::AdtpPerf),
    Vless(Box<calibox_dirtls::Server>),
    Wireguard(Box<calibox_wireguard::InboundConfig>, u32, usize),
}
pub struct Listener {
    name: String,
    addr: SocketAddr,
    interface: Option<Arc<str>>,
    protocol: Protocol,
}
impl Listener {
    pub fn new(config: &calibox_config::Inbound) -> Result<Self> {
        Self::new_with_perf(config, calibox_config::PerfConfig::default().resolve())
    }

    pub fn new_with_perf(
        config: &calibox_config::Inbound,
        perf: calibox_config::ResolvedPerf,
    ) -> Result<Self> {
        let node = &config.node;
        if let Some(iface) = node.interface_name.as_deref() {
            calibox_transport::net::validate_interface_name(iface)?;
        }
        let interface = node.interface_name.as_deref().map(Arc::from);
        let salamander_simd = perf.salamander_xor == calibox_config::ResolvedSimd::Simd;
        let adtp_perf = map_adtp_perf(perf);
        let protocol = match node.kind.as_str() {
            "http" | "https" | "socks5" | "mixed" => Protocol::Proxy(node.decode()?),
            "tproxy" => Protocol::Tproxy(node.decode()?),
            "ss" | "ss2022" => Protocol::Shadowsocks(node.kind.clone(), node.decode()?, adtp_perf),
            "hy2" => {
                let hy2: calibox_hy2::Inbound = node.decode()?;
                Protocol::Hy2(Box::new(hy2.with_salamander_simd(salamander_simd)))
            }
            "tsubasa" => Protocol::Tsubasa(Box::new(node.decode()?)),
            "vless" => Protocol::Vless(Box::new(
                calibox_dirtls::Server::new_with_perf(node.decode()?, Some(adtp_perf))?
                    .with_name(&node.name),
            )),
            "wireguard" => Protocol::Wireguard(
                Box::new(node.decode()?),
                calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes),
                perf.relay_buffer_bytes,
            ),
            other => bail!("unknown inbound type {other}"),
        };
        match &protocol {
            Protocol::Proxy(c) => c.check()?,
            Protocol::Tproxy(c) => c.check()?,
            Protocol::Shadowsocks(kind, c, _) => {
                calibox_ss::validate(kind, c)?;
                if interface.is_some() && c.uses_external_sip003() {
                    bail!("external SIP003 plugin does not support interface-name");
                }
            }
            Protocol::Hy2(c) => c.check()?,
            Protocol::Tsubasa(c) => c.check()?,
            Protocol::Vless(_) => {}
            Protocol::Wireguard(c, ..) => c.check()?,
        }
        Ok(Self {
            name: node.name.clone(),
            addr: config.listen,
            interface,
            protocol,
        })
    }
    /// Bind TCP before publishing the HTTP or SOCKS endpoint to the desktop.
    pub async fn start(
        self,
        handler: Arc<dyn Handler>,
    ) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
        let ingress = Ingress {
            port: Some(self.addr.port()),
            ..Ingress::default()
        };
        let handler = Tagged::wrap(handler, ingress);
        let serve: std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> = match self.protocol
        {
            Protocol::Proxy(config) => {
                let listener = calibox_transport::net::listen_tcp_with_interface(
                    self.addr,
                    false,
                    self.interface.as_deref(),
                )?;
                Box::pin(calibox_proxy::serve_with_interface(
                    listener,
                    self.name,
                    config,
                    self.interface,
                    handler,
                ))
            }
            Protocol::Tproxy(config) => tproxy::prepare_with_interface(
                self.addr,
                self.name,
                config,
                self.interface.as_deref(),
                handler,
            )?,
            Protocol::Vless(server) => {
                let listener = server
                    .bind_with_interface(self.addr, self.interface.as_deref())
                    .await?;
                Box::pin(server.serve(listener, self.name, handler))
            }
            Protocol::Shadowsocks(kind, config, adtp_perf) => Box::pin(
                calibox_ss::prepare_with_options(
                    self.addr,
                    self.name,
                    &kind,
                    config,
                    self.interface.as_deref(),
                    handler,
                    Some(adtp_perf),
                )
                .await?,
            ),
            Protocol::Wireguard(config, tcp_buffer, relay_buffer) => {
                Box::pin(calibox_wireguard::prepare(
                    self.addr,
                    self.name,
                    *config,
                    self.interface.as_deref(),
                    tcp_buffer,
                    relay_buffer,
                    handler,
                )?)
            }
            Protocol::Hy2(config) => Box::pin(calibox_hy2::prepare_with_interface(
                self.addr,
                self.name,
                *config,
                self.interface.as_deref(),
                handler,
            )?),
            Protocol::Tsubasa(config) => Box::pin(calibox_tsubasa::prepare_with_interface(
                self.addr,
                self.name,
                *config,
                self.interface.as_deref(),
                handler,
            )?),
        };
        Ok(serve)
    }

    pub async fn serve(self, handler: Arc<dyn Handler>) -> Result<()> {
        self.start(handler).await?.await
    }
}
