use crate::{
    config::DirectLabOptions,
    quic::QuicTransformAssociation,
    syn_bait::{SynBaitManager, connect_with_syn_bait},
    tcp_desync::DirectLabTcpStream,
};
use anyhow::Result;
use calibox_transport::{ConnectOptions, Flow, Handler, Stream, Upstream, udp::Association};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpStream;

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

/// Experimental direct outbound.
pub struct DirectLab {
    upstream: Upstream,
    options: DirectLabOptions,
    connect: ConnectOptions,
    syn_bait: Option<Arc<SynBaitManager>>,
    dns: Option<calibox_dns::Resolver>,
}

impl DirectLab {
    pub fn new(name: &str, options: DirectLabOptions, upstream: Upstream) -> Self {
        let congestion = options.tcp_congestion.clone();
        Self {
            upstream,
            connect: ConnectOptions {
                tfo: options.tfo,
                happy_eyeballs: options.happy_eyeballs.resolve(),
                congestion: congestion.map(|c| c.with_name("outbound", name)),
                ..Default::default()
            },
            syn_bait: options
                .syn_bait
                .enable
                .then(|| Arc::new(SynBaitManager::new(options.syn_bait.clone()))),
            options,
            dns: None,
        }
    }

    /// `prefer-quic` needs to know what the clients were told about their targets.
    pub fn with_dns(mut self, dns: Option<calibox_dns::Resolver>) -> Self {
        self.dns = dns;
        self
    }

    /// Lets QUIC win the race when the client was told to use it. TCP remains the fallback.
    async fn delay_tcp(&self, host: &str, port: u16) {
        let options = &self.options.prefer_quic;
        if options.enable && port == 443 && self.dns.as_ref().is_some_and(|dns| dns.told_quic(host))
        {
            tokio::time::sleep(Duration::from_millis(options.tcp_delay_ms)).await;
        }
    }
}

#[async_trait::async_trait]
impl Handler for DirectLab {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let (host, port) = (flow.target.host.text(), flow.target.port);
        let (addresses, ()) = tokio::join!(
            self.upstream.addresses(&host, port),
            self.delay_tcp(&host, port)
        );
        let addresses = addresses?;
        let socket = match &self.syn_bait {
            Some(manager) => {
                let race = self.connect.happy_eyeballs.as_ref();
                let cc = self.connect.congestion.as_ref();
                let (options, bind) = (&self.options.syn_bait, &self.upstream.bind);
                let socket =
                    connect_with_syn_bait(&addresses, options, race, bind, cc, manager).await?;
                if let Some(congestion) = cc {
                    congestion.apply(&socket);
                }
                socket
            }
            None => {
                let connect = self.upstream.connect_tcp_to(&addresses, &self.connect);
                connect.await?
            }
        };
        Ok(wrap_tcp_stream(socket, &self.options))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let (host, port) = (flow.target.host.text(), flow.target.port);
        let socket = self.upstream.udp(&host, port, &self.connect).await?;
        Ok(Some(if self.options.has_udp_transforms() {
            let config = self.options.quic_transform_config();
            Box::new(QuicTransformAssociation::with_config(socket, config))
        } else {
            socket
        }))
    }
}
