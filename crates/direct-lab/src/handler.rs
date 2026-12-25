use crate::{
    config::{DirectLabCongestion, DirectLabOptions},
    quic::QuicTransformAssociation,
    syn_bait::{SynBaitManager, connect_with_syn_bait},
    tcp_desync::DirectLabTcpStream,
};
use anyhow::{Result, bail};
use calibox_transport::{
    Flow, Handler, Stream,
    net::{BindOptions, HappyEyeballs, HostResolver},
    udp::Association,
};
use std::sync::Arc;
use tokio::net::{TcpStream, UdpSocket};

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

fn wrap_tcp_stream(socket: TcpStream, options: &DirectLabOptions) -> Stream {
    if !options.has_tcp_transforms() {
        return Box::new(socket);
    }
    let cfg = options.tcp_pipeline_config();
    if cfg.needs_nodelay() {
        let _ = socket.set_nodelay(true);
    }
    Box::new(DirectLabTcpStream::for_tcp(socket, cfg))
}

async fn connect_addresses(
    addresses: &[std::net::SocketAddr],
    options: &DirectLabOptions,
    happy_eyeballs: Option<&HappyEyeballs>,
    congestion: Option<&DirectLabCongestion>,
    bind: &BindOptions,
    syn_bait: Option<&SynBaitManager>,
) -> Result<Stream> {
    let socket = if let Some(manager) = syn_bait {
        connect_with_syn_bait(addresses, &options.syn_bait, happy_eyeballs, bind, manager).await?
    } else {
        calibox_transport::net::connect_addresses_with_bind(
            addresses,
            options.tfo,
            happy_eyeballs,
            bind,
        )
        .await?
    };
    if let Some(congestion) = congestion {
        congestion.apply(&socket);
    }
    Ok(wrap_tcp_stream(socket, options))
}

async fn associate_addresses(
    host: &str,
    addresses: &[std::net::SocketAddr],
    options: &DirectLabOptions,
    happy_eyeballs: Option<&HappyEyeballs>,
    bind: &BindOptions,
) -> Result<Option<Association>> {
    let addresses = bind.filter_addresses(addresses)?;
    let addresses = order_udp_addresses(addresses.as_slice(), happy_eyeballs);
    let mut last_error = None;
    for addr in addresses {
        let socket = match calibox_transport::net::udp_socket_with_bind(addr.is_ipv4(), bind)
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
        let base: Association = Box::new(calibox_transport::udp::Connected(socket));
        let wrapped = if options.has_udp_transforms() {
            Box::new(QuicTransformAssociation::with_config(
                base,
                options.quic_transform_config(),
            ))
        } else {
            base
        };
        return Ok(Some(wrapped));
    }
    match last_error {
        Some(error) => Err(error.into()),
        None => bail!("no resolved UDP address for {host}"),
    }
}

/// Experimental direct outbound sharing `Direct`'s base structure and socket options.
pub struct DirectLab {
    resolver: calibox_dns::Resolver,
    options: DirectLabOptions,
    happy_eyeballs: Option<HappyEyeballs>,
    congestion: Option<DirectLabCongestion>,
    bind: BindOptions,
    syn_bait: Option<Arc<SynBaitManager>>,
}

impl DirectLab {
    pub fn new(resolver: calibox_dns::Resolver) -> Self {
        Self::with_options(resolver, DirectLabOptions::default())
    }

    pub fn with_options(resolver: calibox_dns::Resolver, options: DirectLabOptions) -> Self {
        Self::with_options_and_bind(resolver, options, BindOptions::default())
    }

    pub fn with_options_and_bind(
        resolver: calibox_dns::Resolver,
        options: DirectLabOptions,
        bind: BindOptions,
    ) -> Self {
        let happy_eyeballs = options.happy_eyeballs();
        let congestion = options.congestion();
        let syn_bait = options
            .syn_bait
            .enable
            .then(|| Arc::new(SynBaitManager::new(options.syn_bait.clone())));
        Self {
            resolver,
            options,
            happy_eyeballs,
            congestion,
            bind,
            syn_bait,
        }
    }

    /// Keeps the path history of the node `name` across reloads and restarts.
    pub fn with_name(mut self, name: &str) -> Self {
        self.congestion = self.congestion.map(|c| c.with_name(name));
        self
    }

    pub fn options(&self) -> &DirectLabOptions {
        &self.options
    }

    /// Lets QUIC win the race when the client was told to use it. TCP remains the fallback.
    async fn delay_tcp(&self, flow: &Flow) {
        let options = &self.options.prefer_quic;
        if options.enable
            && flow.target.port == 443
            && self.resolver.told_quic(&flow.target.host.text())
        {
            tokio::time::sleep(std::time::Duration::from_millis(options.tcp_delay_ms)).await;
        }
    }
}

#[async_trait::async_trait]
impl Handler for DirectLab {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let host = flow.target.host.text();
        let addresses = self.resolver.direct_addresses(&host, flow.target.port);
        let (addresses, ()) = tokio::join!(addresses, self.delay_tcp(&flow));
        let addresses = addresses?;
        connect_addresses(
            addresses.as_slice(),
            &self.options,
            self.happy_eyeballs.as_ref(),
            self.congestion.as_ref(),
            &self.bind,
            self.syn_bait.as_deref(),
        )
        .await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let addresses = self
            .resolver
            .direct_addresses(&flow.target.host.text(), flow.target.port)
            .await?;
        associate_addresses(
            &flow.target.host.text(),
            addresses.as_slice(),
            &self.options,
            self.happy_eyeballs.as_ref(),
            &self.bind,
        )
        .await
    }
}

/// Dialer-side equivalent of `DirectLab` for use in `dialer-proxy` chains and dialer groups.
pub struct DirectLabDialer {
    resolver: Option<Arc<HostResolver>>,
    options: DirectLabOptions,
    happy_eyeballs: Option<HappyEyeballs>,
    congestion: Option<DirectLabCongestion>,
    bind: BindOptions,
    syn_bait: Option<Arc<SynBaitManager>>,
}

impl DirectLabDialer {
    pub fn new(
        resolver: Option<Arc<HostResolver>>,
        options: DirectLabOptions,
        bind: BindOptions,
    ) -> Self {
        let happy_eyeballs = options.happy_eyeballs();
        let congestion = options.congestion();
        let syn_bait = options
            .syn_bait
            .enable
            .then(|| Arc::new(SynBaitManager::new(options.syn_bait.clone())));
        Self {
            resolver,
            options,
            happy_eyeballs,
            congestion,
            bind,
            syn_bait,
        }
    }

    /// Keeps the path history of the node `name` across reloads and restarts.
    pub fn with_name(mut self, name: &str) -> Self {
        self.congestion = self.congestion.map(|c| c.with_name(name));
        self
    }

    pub fn options(&self) -> &DirectLabOptions {
        &self.options
    }
}

#[async_trait::async_trait]
impl Handler for DirectLabDialer {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addresses = calibox_transport::net::resolve_host(
            &flow.target.host.text(),
            flow.target.port,
            self.resolver.as_deref(),
        )
        .await?;
        connect_addresses(
            addresses.as_slice(),
            &self.options,
            self.happy_eyeballs.as_ref(),
            self.congestion.as_ref(),
            &self.bind,
            self.syn_bait.as_deref(),
        )
        .await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let addresses = calibox_transport::net::resolve_host(
            &flow.target.host.text(),
            flow.target.port,
            self.resolver.as_deref(),
        )
        .await?;
        associate_addresses(
            &flow.target.host.text(),
            addresses.as_slice(),
            &self.options,
            self.happy_eyeballs.as_ref(),
            &self.bind,
        )
        .await
    }
}
