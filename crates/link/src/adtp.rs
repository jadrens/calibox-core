//! ADTP connections, shared by every protocol that runs over `adtp-*`.
use anyhow::{Result, ensure};
use calibox_adtp::{
    AdtpConnection, AdtpPerf, AdtpStream, ClientConfig, ClientPool, Listener, ServerConfig,
    SimdMode,
};
use calibox_config::{PerfProfile, ResolvedPerf, ResolvedSimd};
use calibox_transport::{Upstream, net::BindOptions};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

const DNS_TTL: Duration = Duration::from_secs(30);
const WAITING_STREAMS: usize = 256;

/// The tuning that `perf` of the core gives to every connection.
pub fn perf(perf: ResolvedPerf) -> AdtpPerf {
    let profile = match perf.profile {
        PerfProfile::LowMem
        | PerfProfile::LowCompute
        | PerfProfile::ClientLite
        | PerfProfile::ServerLite => calibox_adtp::PerfProfile::LowMemory,
        PerfProfile::Client | PerfProfile::Server | PerfProfile::Dynamic => {
            calibox_adtp::PerfProfile::Balanced
        }
        PerfProfile::ClientHeavy | PerfProfile::ServerHeavy | PerfProfile::MaxThroughput => {
            calibox_adtp::PerfProfile::MaxThroughput
        }
    };
    let simd = |mode| match mode {
        ResolvedSimd::Scalar => SimdMode::Scalar,
        ResolvedSimd::Simd => SimdMode::Simd,
    };
    let mut adtp = AdtpPerf::from_profile(profile);
    adtp.gf256_fec = simd(perf.gf256_fec);
    adtp.checksum = simd(perf.checksum);
    adtp.conn_window = perf.adtp_conn_window_bytes;
    adtp.stream_window = perf.adtp_stream_window_bytes;
    adtp.fec_max_window = perf.adtp_fec_max_window;
    adtp.replay_window_packets = perf.adtp_replay_window;
    adtp
}

/// The connections to one server.
pub struct Client {
    server: String,
    port: u16,
    /// `server_addr` is only filled in for a pool.
    config: ClientConfig,
    upstream: Upstream,
    pool: Pool,
}

enum Pool {
    Fixed(Arc<ClientPool>),
    /// The server has a name, so its address can change.
    Resolved(Mutex<Option<Resolved>>),
}

struct Resolved {
    addr: SocketAddr,
    at: Instant,
    pool: Arc<ClientPool>,
}

impl Client {
    pub fn new(
        server: &str,
        port: u16,
        mut config: ClientConfig,
        perf: Option<AdtpPerf>,
        upstream: Upstream,
    ) -> Result<Self> {
        ensure!(
            upstream.dialer.is_none(),
            "ADTP does not support dialer-proxy"
        );
        if let Some(perf) = perf {
            config.perf.inherit_defaults_from(perf);
            config.perf.validate()?;
        }
        if upstream.bind.interface.is_some() {
            check_interface(config.supports_interface_name())?;
        }
        config.bind = upstream.bind.clone();
        let fixed = if config.server_addr != ClientConfig::default().server_addr {
            Some(config.server_addr)
        } else {
            let ip = server.parse::<IpAddr>().ok();
            ip.map(|ip| SocketAddr::new(ip, port))
        };
        let pool = match fixed {
            Some(addr) => Pool::Fixed(new_pool(&config, addr)?),
            None => {
                let mut check = config.clone();
                check.server_addr = (Ipv4Addr::LOCALHOST, port).into();
                check.validate()?;
                Pool::Resolved(Mutex::new(None))
            }
        };
        Ok(Self {
            server: server.to_owned(),
            port,
            config,
            upstream,
            pool,
        })
    }

    pub fn with_upstream(&self, upstream: Upstream) -> Result<Self> {
        Self::new(&self.server, self.port, self.config.clone(), None, upstream)
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    pub async fn stream(&self) -> Result<AdtpStream> {
        self.try_pools(|pool| async move { Ok(pool.open_stream().await?) })
            .await
    }

    pub async fn connection(&self) -> Result<AdtpConnection> {
        self.try_pools(|pool| async move { Ok(pool.get_connection().await?) })
            .await
    }

    /// Looks the server up again if `open` fails, and retries if its address has changed.
    async fn try_pools<T, F>(&self, open: impl Fn(Arc<ClientPool>) -> F + Send + Sync) -> Result<T>
    where
        F: Future<Output = Result<T>> + Send,
    {
        let cached = match &self.pool {
            Pool::Fixed(pool) => return open(pool.clone()).await,
            Pool::Resolved(cached) => cached,
        };
        let pool = self.resolve(cached, false).await?;
        match open(pool.clone()).await {
            Ok(opened) => Ok(opened),
            Err(error) => {
                let fresh = self.resolve(cached, true).await?;
                if Arc::ptr_eq(&pool, &fresh) {
                    return Err(error);
                }
                open(fresh).await
            }
        }
    }

    async fn resolve(
        &self,
        cached: &Mutex<Option<Resolved>>,
        refresh: bool,
    ) -> Result<Arc<ClientPool>> {
        if !refresh
            && let Some(entry) = &*cached.lock().await
            && entry.at.elapsed() < DNS_TTL
        {
            return Ok(entry.pool.clone());
        }
        let addresses = self.upstream.addresses(&self.server, self.port).await?;
        let Some(&addr) = addresses.first() else {
            anyhow::bail!("no address resolved for {}:{}", self.server, self.port);
        };
        let mut cached = cached.lock().await;
        if let Some(entry) = &mut *cached
            && entry.addr == addr
        {
            entry.at = Instant::now();
            return Ok(entry.pool.clone());
        }
        let pool = new_pool(&self.config, addr)?;
        *cached = Some(Resolved {
            addr,
            at: Instant::now(),
            pool: pool.clone(),
        });
        Ok(pool)
    }

    pub fn on_network_changed(&self) {
        match &self.pool {
            Pool::Fixed(pool) => pool.on_network_changed(),
            // Being resolved right now: its pool is new, or about to be used.
            Pool::Resolved(cached) => {
                if let Ok(entry) = cached.try_lock()
                    && let Some(entry) = &*entry
                {
                    entry.pool.on_network_changed();
                }
            }
        }
    }
}

fn check_interface(supported: bool) -> Result<()> {
    ensure!(
        supported,
        "interface-name needs ftcp-mode raw; the other modes use driver-iface and tun-name"
    );
    Ok(())
}

fn new_pool(config: &ClientConfig, addr: SocketAddr) -> Result<Arc<ClientPool>> {
    Ok(Arc::new(ClientPool::new(for_server(config, addr)?)?))
}

fn for_server(config: &ClientConfig, addr: SocketAddr) -> Result<ClientConfig> {
    let mut config = config.clone();
    config.server_addr = addr;
    if !config.bind.is_empty() {
        let local = config.bind.local_udp_addr(addr.is_ipv4())?;
        config.bind_addr.get_or_insert(local);
    }
    Ok(config)
}

/// Checks the settings of an inbound before its address is known.
pub fn server_config(mut config: ServerConfig, perf: Option<AdtpPerf>) -> Result<ServerConfig> {
    if let Some(perf) = perf {
        config.perf.inherit_defaults_from(perf);
        config.perf.validate()?;
    }
    config.listen_addr = (Ipv4Addr::UNSPECIFIED, 0).into();
    config.validate()?;
    Ok(config)
}

pub async fn bind(
    config: ServerConfig,
    listen: SocketAddr,
    interface: Option<&str>,
) -> Result<Listener> {
    let mark = calibox_transport::net::routing_mark();
    let config = for_listener(config, listen, interface, mark)?;
    Ok(Listener::bind(config).await?)
}

fn for_listener(
    mut config: ServerConfig,
    listen: SocketAddr,
    interface: Option<&str>,
    mark: u32,
) -> Result<ServerConfig> {
    config.listen_addr = listen;
    let supports_interface_name = config.supports_interface_name();
    let mut bind: BindOptions = config.bind;
    if interface.is_some() {
        check_interface(supports_interface_name)?;
        bind = bind.with_interface(interface);
    }
    if bind.routing_mark.is_none_or(|m| m == 0) {
        bind.routing_mark = (mark != 0).then_some(mark);
    }
    config.bind = bind;
    config.validate()?;
    Ok(config)
}

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The streams of every connection to a listener.
pub struct Streams {
    listener: Listener,
    connections: JoinSet<()>,
    sender: mpsc::Sender<(AdtpStream, SocketAddr)>,
    streams: mpsc::Receiver<(AdtpStream, SocketAddr)>,
    datagrams: Option<Box<dyn Fn(AdtpConnection, SocketAddr) -> Task + Send + Sync>>,
}

impl Streams {
    pub fn new(listener: Listener) -> Self {
        let (sender, streams) = mpsc::channel(WAITING_STREAMS);
        Self {
            listener,
            connections: JoinSet::new(),
            sender,
            streams,
            datagrams: None,
        }
    }

    /// Runs `serve` next to the streams of each connection, to handle its datagrams.
    pub fn with_datagrams<F>(
        mut self,
        serve: impl Fn(AdtpConnection, SocketAddr) -> F + Send + Sync + 'static,
    ) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.datagrams = Some(Box::new(move |connection, peer| {
            Box::pin(serve(connection, peer))
        }));
        self
    }

    /// Can be used in `select!`: nothing is lost if it is dropped.
    pub async fn next(&mut self) -> Result<(AdtpStream, SocketAddr)> {
        loop {
            tokio::select! {
                Some(stream) = self.streams.recv() => return Ok(stream),
                Some(_) = self.connections.join_next(), if !self.connections.is_empty() => {}
                accepted = self.listener.accept() => self.serve(accepted?),
            }
        }
    }

    fn serve(&mut self, connection: AdtpConnection) {
        struct CloseOnDrop(AdtpConnection);
        impl Drop for CloseOnDrop {
            fn drop(&mut self) {
                self.0.close(0, "listener closed");
            }
        }

        let peer = connection.peer_addr();
        if let Some(datagrams) = &self.datagrams {
            self.connections.spawn(datagrams(connection.clone(), peer));
        }
        let sender = self.sender.clone();
        self.connections.spawn(async move {
            let guard = CloseOnDrop(connection);
            loop {
                match guard.0.accept_stream().await {
                    Ok(stream) => {
                        if sender.send((stream, peer)).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, %peer, "ADTP connection closed");
                        break;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use calibox_adtp::CarrierKind;

    /// A carrier, and `ftcp-mode` for `adtp-ftcp`.
    type Carrier = (CarrierKind, &'static str);
    const UDP: Carrier = (CarrierKind::Udp, "auto");
    const DRIVER: Carrier = (CarrierKind::Ftcp, "driver");
    const RAW: Carrier = (CarrierKind::Ftcp, "raw");
    const AUTO: Carrier = (CarrierKind::Ftcp, "auto");

    fn client(server: &str, (carrier, mode): Carrier, bind: &BindOptions) -> Result<Client> {
        let mut config: ClientConfig = serde_json::from_value(serde_json::json!({
            "psk": "22".repeat(32),
            "ftcp-mode": mode,
        }))?;
        config.carrier = carrier;
        let upstream = Upstream {
            bind: bind.clone(),
            ..Default::default()
        };
        Client::new(server, 443, config, None, upstream)
    }

    #[test]
    fn clients_keep_the_bind_options() -> Result<()> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let mark = BindOptions::default().with_routing_mark(Some(0x1234));
        let device = mark.clone().with_interface(Some("eth0"));
        let ip = mark.clone().with_ips(Some(Ipv4Addr::LOCALHOST), None);
        for (server, carrier, bind) in [
            ("127.0.0.1", UDP, &mark),
            ("127.0.0.1", DRIVER, &ip),
            ("127.0.0.1", RAW, &device),
            ("127.0.0.1", AUTO, &device),
            ("adtp.example.test", UDP, &device),
        ] {
            let client = client(server, carrier, bind)?;
            let config = for_server(client.config(), addr)?;
            assert_eq!(config.carrier_options().bind, *bind);
            assert_eq!(config.server_addr, addr);
            assert!(config.bind_addr.is_some());
            let fixed = matches!(client.pool, Pool::Fixed(_));
            assert_eq!(fixed, server == "127.0.0.1");
        }
        for server in ["127.0.0.1", "adtp.example.test"] {
            assert!(client(server, DRIVER, &device).is_err());
        }

        // Another upstream replaces all of it.
        let moved = client("127.0.0.1", UDP, &ip)?.with_upstream(Upstream {
            bind: mark.clone(),
            ..Default::default()
        })?;
        assert_eq!(moved.config().bind, mark);
        assert_eq!(moved.config().bind_addr, None);
        Ok(())
    }

    #[test]
    fn listeners_take_the_interface_and_the_mark() -> Result<()> {
        let listen: SocketAddr = "127.0.0.1:8443".parse()?;
        let bind = |(carrier, mode): Carrier, interface, mark| -> Result<BindOptions> {
            let mut config: ServerConfig =
                serde_json::from_value(serde_json::json!({ "ftcp-mode": mode }))?;
            config.carrier = carrier;
            let config = for_listener(config, listen, interface, mark)?;
            assert_eq!(config.listen_addr, listen);
            Ok(config.carrier_options().bind)
        };
        for carrier in [UDP, RAW, AUTO] {
            let options = bind(carrier, Some("eth0"), 0x4242)?;
            assert_eq!(options.interface.as_deref(), Some("eth0"));
            assert_eq!(options.routing_mark, Some(0x4242));
        }
        let options = bind(UDP, None, 0)?;
        assert_eq!((options.interface, options.routing_mark), (None, None));
        assert!(bind(DRIVER, Some("eth0"), 0).is_err());
        let options = bind(DRIVER, None, 0x7777)?;
        assert_eq!(options.routing_mark, Some(0x7777));
        Ok(())
    }

    #[test]
    fn perf_propagates_global_tuning_and_preserves_node_overrides() {
        let cfg = calibox_config::PerfConfig {
            profile: calibox_config::PerfProfile::Client,
            adtp_conn_window_kb: calibox_config::ProfileOr::Set(8192),
            adtp_stream_window_kb: calibox_config::ProfileOr::Set(2048),
            adtp_fec_max_window: calibox_config::ProfileOr::Set(48),
            adtp_replay_window: calibox_config::ProfileOr::Set(4096),
            ..Default::default()
        };
        let resolved = cfg.resolve();
        let global_adtp = perf(resolved);
        assert_eq!(global_adtp.conn_window, 8192 * 1024);
        assert_eq!(global_adtp.stream_window, 2048 * 1024);
        assert_eq!(global_adtp.fec_max_window, 48);
        assert_eq!(global_adtp.replay_window_packets, 4096);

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

    #[cfg(target_os = "linux")]
    #[test]
    fn ftcp_tls_target_port_443_is_checked_against_actual_listener() -> Result<()> {
        let mut config: ServerConfig = serde_json::from_value(serde_json::json!({
            "target": "127.0.0.1:443",
            "cipher": "auto",
            "psks": ["33".repeat(32)],
        }))?;
        config.carrier = CarrierKind::FtcpTls;
        let checked = server_config(config, None)?;
        assert!(for_listener(checked.clone(), "0.0.0.0:8443".parse()?, None, 0).is_ok());
        assert!(for_listener(checked, "0.0.0.0:443".parse()?, None, 0).is_err());
        Ok(())
    }
}
