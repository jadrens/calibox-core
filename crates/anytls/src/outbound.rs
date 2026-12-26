use std::sync::Arc;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use calibox_transport::udp::Association;
use calibox_transport::{ConnectOptions, Flow, Handler, Stream, Upstream};
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use crate::config::{DEFAULT_IDLE_CHECK_INTERVAL, DEFAULT_IDLE_TIMEOUT, Proxy};
use crate::session::SessionClient;
use crate::tls::build_client_config;
use crate::uot::{UotDatagram, v2_target};

/// AnyTLS outbound client implementing `calibox_transport::Handler`.
pub struct Outbound {
    name: String,
    config: Proxy,
    enable_udp: bool,
    client: Arc<SessionClient>,
    _upstream: Upstream,
}

impl Outbound {
    pub fn new(config: Proxy) -> Result<Self> {
        Self::build(config, "anytls".to_string(), Upstream::default())
    }

    pub fn with_name(mut self, name: &str) -> Self {
        self.name = name.to_string();
        self
    }

    pub fn with_upstream(self, upstream: Upstream) -> Result<Self> {
        self.client.close();
        Self::build(self.config, self.name, upstream)
    }

    pub fn new_with_upstream(config: Proxy, upstream: Upstream) -> Result<Self> {
        Self::build(config, "anytls".to_string(), upstream)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn client(&self) -> &Arc<SessionClient> {
        &self.client
    }

    fn build(config: Proxy, name: String, upstream: Upstream) -> Result<Self> {
        if config.tfo {
            bail!("tcp_fast_open is not supported with anytls outbound");
        }
        if config.server.is_empty() || config.port == 0 {
            bail!("anytls outbound requires non-empty server and non-zero port");
        }
        config.happy_eyeballs.validate()?;

        let tls_cfg = build_client_config(&config.tls)?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name_str = config
            .tls
            .server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| config.server.trim_matches(['[', ']']).to_owned());
        let server_name = match ServerName::try_from(server_name_str) {
            Ok(sn) => sn.to_owned(),
            Err(_) if config.tls.disable_sni => {
                ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED).into())
            }
            Err(e) => return Err(e).context("invalid anytls tls server-name / SNI"),
        };

        let connect_opts = ConnectOptions {
            tfo: false,
            happy_eyeballs: config.happy_eyeballs.resolve(),
            congestion: config
                .congestion
                .clone()
                .map(|c| c.with_name("outbound", &name)),
            udp_buffer: 0,
        };

        let host = config.server.clone();
        let port = config.port;
        let dial_upstream = upstream.clone();
        let dial_fn = Arc::new(move || {
            let connector = connector.clone();
            let server_name = server_name.clone();
            let host = host.clone();
            let opts = connect_opts.clone();
            let upstream = dial_upstream.clone();
            Box::pin(async move {
                let tcp = upstream.tcp(&host, port, &opts).await?;
                let tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .context("anytls client tls handshake failed")?;
                Ok(Box::new(tls_stream) as Stream)
            })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Result<Stream>> + Send>>
        });

        let min_timer = std::time::Duration::from_secs(5);
        let check_interval = match config.idle_session_check_interval {
            Some(d) if d > min_timer => d,
            _ => DEFAULT_IDLE_CHECK_INTERVAL,
        };
        let idle_timeout = match config.idle_session_timeout {
            Some(d) if d > min_timer => d,
            _ => DEFAULT_IDLE_TIMEOUT,
        };
        let metadata = config
            .client_metadata
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("calibox/{}", env!("CARGO_PKG_VERSION")));

        let client = SessionClient::new(
            config.password.clone(),
            metadata,
            check_interval,
            idle_timeout,
            config.min_idle_session,
            dial_fn,
        );
        client.set_disable_reuse(config.disable_reuse);

        Ok(Self {
            name,
            enable_udp: config.enable_udp,
            config,
            client,
            _upstream: upstream,
        })
    }
}

#[async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        self.client.create_stream(&flow.target).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if !self.enable_udp {
            return Ok(None);
        }
        let stream = self.client.create_stream(&v2_target()).await?;
        let dgram = UotDatagram::connect(stream, flow.target).await?;
        Ok(Some(Box::new(dgram) as Association))
    }

    fn on_network_changed(&self) {
        let client = Arc::clone(&self.client);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                client.reset().await;
            });
        }
    }
}
