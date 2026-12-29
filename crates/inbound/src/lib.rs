//! Builds a listener from the settings of an inbound. A new protocol needs a row in
//! `calibox_config::PROTOCOLS`, a function here and a line in [`prepare`].
pub mod tproxy;

use anyhow::{Result, bail};
use calibox_config::{Node, ResolvedPerf, ResolvedSimd};
use calibox_transport::{
    Handler, Ingress, Tagged,
    net::{listen_tcp_with_interface, validate_interface_name},
};
use std::{net::SocketAddr, pin::Pin, sync::Arc};

type Serving = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
type Starting = Pin<Box<dyn Future<Output = Result<Serving>> + Send>>;
type Start = Box<dyn FnOnce(Bind, Arc<dyn Handler>) -> Starting + Send>;

struct Bind {
    addr: SocketAddr,
    name: String,
    interface: Option<Arc<str>>,
}

/// `f` binds the sockets and returns the future that serves them.
fn start<F, S>(f: impl FnOnce(Bind, Arc<dyn Handler>) -> F + Send + 'static) -> Start
where
    F: Future<Output = Result<S>> + Send + 'static,
    S: Future<Output = Result<()>> + Send + 'static,
{
    Box::new(move |bind, handler| {
        let starting = f(bind, handler);
        Box::pin(async move { Ok(Box::pin(starting.await?) as Serving) })
    })
}

/// Checks the settings of a node.
fn prepare(node: &Node, perf: ResolvedPerf) -> Result<Start> {
    match node.kind.as_str() {
        "http" | "https" | "socks5" | "mixed" => proxy(node),
        "tproxy" => transparent(node),
        "ss" | "ss2022" => shadowsocks(node, perf),
        "vless" => vless(node, perf),
        "lfp" => lfp(node, perf),
        "hy2" => hy2(node, perf),
        "tuic" => tuic(node),
        "anytls" => anytls(node),
        "naive" => naive(node),
        "sudoku" => sudoku(node),
        #[cfg(feature = "tsubasa")]
        "tsubasa" => tsubasa(node),
        "wireguard" => wireguard(node, perf),
        other => bail!("unknown inbound type {other}"),
    }
}

fn proxy(node: &Node) -> Result<Start> {
    let config: calibox_proxy::Inbound = node.decode()?;
    config.check()?;
    Ok(start(async move |bind: Bind, handler| {
        let listener = listen_tcp_with_interface(bind.addr, false, bind.interface.as_deref())?;
        Ok(calibox_proxy::serve_with_interface(
            listener,
            bind.name,
            config,
            bind.interface,
            handler,
        ))
    }))
}

fn transparent(node: &Node) -> Result<Start> {
    let config: tproxy::Config = node.decode()?;
    config.check()?;
    Ok(start(async move |bind: Bind, handler| {
        let interface = bind.interface.as_deref();
        tproxy::prepare_with_interface(bind.addr, bind.name, config, interface, handler)
    }))
}

fn shadowsocks(node: &Node, perf: ResolvedPerf) -> Result<Start> {
    let config: calibox_ss::Inbound = node.decode()?;
    let kind = node.kind.clone();
    calibox_ss::validate(&kind, &config)?;
    if node.interface_name.is_some() && config.uses_external_sip003() {
        bail!("external SIP003 plugin does not support interface-name");
    }
    let perf = calibox_link::adtp::perf(perf);
    Ok(start(async move |bind: Bind, handler| {
        calibox_ss::prepare_with_options(
            bind.addr,
            bind.name,
            &kind,
            config,
            bind.interface.as_deref(),
            handler,
            Some(perf),
        )
        .await
    }))
}

fn vless(node: &Node, perf: ResolvedPerf) -> Result<Start> {
    let perf = calibox_link::adtp::perf(perf);
    let server =
        calibox_dirtls::Server::new_with_perf(node.decode()?, Some(perf))?.with_name(&node.name);
    Ok(start(async move |bind: Bind, handler| {
        let interface = bind.interface.as_deref();
        let listener = server.bind_with_interface(bind.addr, interface).await?;
        Ok(server.serve(listener, bind.name, handler))
    }))
}

#[cfg(target_os = "linux")]
fn lfp(node: &Node, perf: ResolvedPerf) -> Result<Start> {
    let buffers = calibox_lfp::Buffers {
        tcp: calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes),
        relay: perf.relay_buffer_bytes,
    };
    let perf = calibox_link::adtp::perf(perf);
    let server = calibox_lfp::Server::new(&node.name, node.decode()?, Some(perf))?;
    Ok(start(async move |bind: Bind, handler| {
        let interface = bind.interface.as_deref();
        server
            .start(bind.addr, interface, bind.name, buffers, handler)
            .await
    }))
}

#[cfg(not(target_os = "linux"))]
fn lfp(node: &Node, _: ResolvedPerf) -> Result<Start> {
    node.decode::<calibox_lfp::InboundConfig>()?.check()?;
    bail!("lfp inbounds need Linux")
}

fn hy2(node: &Node, perf: ResolvedPerf) -> Result<Start> {
    let config: calibox_hy2::Inbound = node.decode()?;
    let config = config.with_salamander_simd(perf.salamander_xor == ResolvedSimd::Simd);
    config.check()?;
    Ok(start(async move |bind: Bind, handler| {
        let interface = bind.interface.as_deref();
        calibox_hy2::prepare_with_interface(bind.addr, bind.name, config, interface, handler)
    }))
}

fn anytls(node: &Node) -> Result<Start> {
    let config: calibox_anytls::Inbound = node.decode()?;
    config.check()?;
    Ok(start(async move |bind: Bind, handler| {
        let interface = bind.interface.as_deref();
        calibox_anytls::prepare_with_interface(bind.addr, bind.name, config, interface, handler)
            .await
    }))
}

fn naive(node: &Node) -> Result<Start> {
    let config: calibox_naive::Inbound = node.decode()?;
    config.check()?;
    Ok(start(async move |bind: Bind, handler| {
        let interface = bind.interface.as_deref();
        calibox_naive::prepare_with_interface(bind.addr, bind.name, config, interface, handler)
            .await
    }))
}

fn sudoku(node: &Node) -> Result<Start> {
    let config: calibox_sudoku::Inbound = node.decode()?;
    config.check()?;
    Ok(start(async move |bind: Bind, handler| {
        let interface = bind.interface.as_deref();
        calibox_sudoku::prepare_with_interface(bind.addr, bind.name, config, interface, handler)
            .await
    }))
}

fn tuic(node: &Node) -> Result<Start> {
    let config: calibox_tuic::Inbound = node.decode()?;
    config.check()?;
    Ok(start(async move |bind: Bind, handler| {
        let interface = bind.interface.as_deref();
        calibox_tuic::prepare_with_interface(bind.addr, bind.name, config, interface, handler)
    }))
}

#[cfg(feature = "tsubasa")]
fn tsubasa(node: &Node) -> Result<Start> {
    use anyhow::{Context, ensure};
    let (config, http_target): (
        calibox_tsubasa::Inbound,
        Option<calibox_cover_site::HttpTargetConfig>,
    ) = node.decode_with_option("http-target")?;
    config.check()?;
    let cover_site = match http_target {
        Some(http) => {
            ensure!(
                config.look_site.is_none(),
                "tsubasa inbound look-site and http-target are mutually exclusive"
            );
            ensure!(
                config.look != calibox_tsubasa::LookMode::None,
                "tsubasa inbound http-target requires look: quic or look: tls"
            );
            Some(Arc::new(http.build_with_label(0, "http-target")?))
        }
        None => None,
    };
    Ok(start(async move |bind: Bind, handler| {
        let mut config = config;
        let cover = match &cover_site {
            Some(site) => {
                let mode = match (config.transport.uses_udp(), config.transport.uses_faketcp()) {
                    (true, true) => calibox_cover_site::ListenMode::Both,
                    (false, true) => calibox_cover_site::ListenMode::Tls,
                    (true, false) => calibox_cover_site::ListenMode::H3,
                    (false, false) => unreachable!(),
                };
                let listener = site
                    .listen(mode)
                    .context("failed to start tsubasa http-target cover listener")?;
                config.look_site = Some(listener.local_addr().to_string());
                Some(listener)
            }
            None => None,
        };
        let interface = bind.interface.as_deref();
        let serving = calibox_tsubasa::prepare_with_interface(
            bind.addr, bind.name, config, interface, handler,
        )?;
        Ok(async move {
            let _cover = cover;
            serving.await
        })
    }))
}

fn wireguard(node: &Node, perf: ResolvedPerf) -> Result<Start> {
    let config: calibox_wireguard::InboundConfig = node.decode()?;
    config.check()?;
    Ok(start(async move |bind: Bind, handler| {
        calibox_wireguard::prepare(
            bind.addr,
            bind.name,
            config,
            bind.interface.as_deref(),
            calibox_wireguard::tcp_buffer(perf.tun_tcp_buffer_bytes),
            perf.relay_buffer_bytes,
            handler,
        )
    }))
}

pub struct Listener {
    bind: Bind,
    start: Start,
}

impl Listener {
    pub fn new(config: &calibox_config::Inbound) -> Result<Self> {
        Self::new_with_perf(config, calibox_config::PerfConfig::default().resolve())
    }

    pub fn new_with_perf(config: &calibox_config::Inbound, perf: ResolvedPerf) -> Result<Self> {
        let node = &config.node;
        if let Some(interface) = node.interface_name.as_deref() {
            validate_interface_name(interface)?;
        }
        Ok(Self {
            bind: Bind {
                addr: config.listen,
                name: node.name.clone(),
                interface: node.interface_name.as_deref().map(Arc::from),
            },
            start: prepare(node, perf)?,
        })
    }

    /// Binds the sockets, so that they are ready before the address is published. The result
    /// serves them.
    pub async fn start(
        self,
        handler: Arc<dyn Handler>,
    ) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
        let ingress = Ingress {
            port: Some(self.bind.addr.port()),
            ..Ingress::default()
        };
        (self.start)(self.bind, Tagged::wrap(handler, ingress)).await
    }

    pub async fn serve(self, handler: Arc<dyn Handler>) -> Result<()> {
        self.start(handler).await?.await
    }
}
