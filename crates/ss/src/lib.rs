//! Calibox SS (SIP004) and SS2022 (SIP022) handlers.

mod custom_cipher;
mod plugin;
mod tcp;
mod tfo;
mod udp;
mod uot;

use std::{
    collections::HashSet,
    hash::{BuildHasherDefault, Hasher},
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use calibox_link::{OrAdtp, adtp};
use calibox_transport::net::{Congestion, WithTfo, deserialize_congestion};
use calibox_transport::{
    ConnectOptions, Flow, Handler, Host, Origin, Stream, Target, Upstream, udp::Association,
};
use rand::Rng;
use serde::Deserialize;
use shadowsocks::{
    ServerAddr, ServerConfig,
    config::{ReplayAttackPolicy, ServerType},
    context::{Context, SharedContext},
    crypto::CipherKind,
    relay::Address,
};
use tokio::time::timeout;

pub use crate::plugin::PluginOpts;

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

fn default_udp() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(untagged)]
pub enum UdpOverTcp {
    #[default]
    Disabled,
    Bool(bool),
    Version(u8),
    Config(UdpOverTcpConfig),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpOverTcpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub version: Option<u8>,
}

impl UdpOverTcp {
    fn resolve(&self, override_version: Option<u8>) -> Result<Option<u8>> {
        if let Some(ver) = override_version {
            ensure!(matches!(ver, 1 | 2), "invalid udp-over-tcp version");
        }
        match self {
            Self::Disabled | Self::Bool(false) => Ok(None),
            Self::Bool(true) => Ok(Some(override_version.unwrap_or(2))),
            Self::Version(v) => {
                ensure!(matches!(v, 1 | 2), "invalid udp-over-tcp version");
                Ok(Some(override_version.unwrap_or(*v)))
            }
            Self::Config(cfg) => {
                if let Some(v) = cfg.version {
                    ensure!(matches!(v, 1 | 2), "invalid udp-over-tcp version");
                }
                if !cfg.enabled {
                    return Ok(None);
                }
                Ok(Some(override_version.or(cfg.version).unwrap_or(2)))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyTransportConfig {}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Sip003TransportConfig {
    pub plugin: String,
    #[serde(default)]
    pub opts: Option<PluginOpts>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SsTransport {
    Tcp {
        #[serde(default)]
        config: EmptyTransportConfig,
    },
    TcpPlugObfs {
        #[serde(default)]
        config: Option<PluginOpts>,
    },
    WsPlugV2ray {
        #[serde(default)]
        config: Option<PluginOpts>,
    },
    TcpPlugSip003 {
        config: Sip003TransportConfig,
    },
}

impl Default for SsTransport {
    fn default() -> Self {
        Self::Tcp {
            config: EmptyTransportConfig {},
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_udp", rename = "allow-udp")]
    pub udp: bool,
    #[serde(default)]
    pub transport: WithTfo<OrAdtp<SsTransport, calibox_adtp::ServerConfig>>,
    #[serde(default, deserialize_with = "deserialize_congestion")]
    pub tcp_congestion: Option<Congestion>,
}

impl Inbound {
    pub fn uses_external_sip003(&self) -> bool {
        matches!(
            self.transport.kind,
            OrAdtp::Other(SsTransport::TcpPlugSip003 { .. })
        )
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_udp", rename = "allow-udp")]
    pub udp: bool,
    #[serde(default)]
    pub transport: WithTfo<OrAdtp<SsTransport, calibox_adtp::ClientConfig>>,
    #[serde(default)]
    pub udp_over_tcp: UdpOverTcp,
    #[serde(default)]
    pub udp_over_tcp_version: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_congestion")]
    pub tcp_congestion: Option<Congestion>,
}

impl Proxy {
    pub fn with_name(mut self, name: &str) -> Self {
        self.tcp_congestion = self.tcp_congestion.map(|c| c.with_name("outbound", name));
        self
    }
}

type ResolvedServerConfig = (
    ServerConfig,
    Option<(custom_cipher::CustomCipherKind, [u8; 32])>,
);

fn server_config(
    kind: &str,
    addr: ServerAddr,
    cipher: &str,
    password: &str,
    allow_identity_keys: bool,
) -> Result<ResolvedServerConfig> {
    if let Some(custom_kind) = custom_cipher::CustomCipherKind::parse(kind, cipher) {
        let master_key = custom_kind.derive_master_key(password, allow_identity_keys)?;
        let placeholder_method = if custom_kind.is_aead_2022() {
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
        } else {
            CipherKind::CHACHA20_POLY1305
        };
        let placeholder_pw = if custom_kind.is_aead_2022() {
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, master_key)
        } else if password.is_empty() {
            "none".to_owned()
        } else {
            password.to_owned()
        };
        let cfg = ServerConfig::new(addr, placeholder_pw, placeholder_method)
            .map_err(|_| anyhow!("invalid Shadowsocks key encoding or length"))?;
        return Ok((cfg, Some((custom_kind, master_key))));
    }
    use CipherKind::*;
    let method = match (kind, cipher) {
        ("ss", "aes-128-gcm") => AES_128_GCM,
        ("ss", "aes-256-gcm") => AES_256_GCM,
        ("ss", "chacha20-ietf-poly1305") => CHACHA20_POLY1305,
        ("ss2022", "2022-blake3-aes-128-gcm") => AEAD2022_BLAKE3_AES_128_GCM,
        ("ss2022", "2022-blake3-aes-256-gcm") => AEAD2022_BLAKE3_AES_256_GCM,
        ("ss2022", "2022-blake3-chacha20-poly1305") => AEAD2022_BLAKE3_CHACHA20_POLY1305,
        _ => bail!("invalid Shadowsocks type or cipher"),
    };
    ensure!(!password.is_empty(), "missing Shadowsocks password");
    if method.is_aead_2022() && !allow_identity_keys {
        ensure!(
            !password.contains(':'),
            "SS2022 requires a single base64 key"
        );
    }
    let cfg = ServerConfig::new(addr, password, method)
        .map_err(|_| anyhow!("invalid Shadowsocks key encoding or length"))?;
    Ok((cfg, None))
}

fn check_congestion<A>(
    transport: &OrAdtp<SsTransport, A>,
    congestion: &Option<Congestion>,
) -> Result<()> {
    let transport = match transport {
        _ if congestion.is_none() => return Ok(()),
        OrAdtp::Adtp(_) => "ADTP transport",
        OrAdtp::Other(SsTransport::TcpPlugSip003 { .. }) => "external SIP003 plugin",
        OrAdtp::Other(_) => return Ok(()),
    };
    bail!("{transport} does not support tcp-congestion")
}

pub fn validate(kind: &str, config: &Inbound) -> Result<()> {
    check_congestion(&config.transport.kind, &config.tcp_congestion)?;
    let placeholder = SocketAddr::from(([127, 0, 0, 1], 0));
    server_config(
        kind,
        placeholder.into(),
        &config.cipher,
        &config.password,
        false,
    )?;
    let transport = match &config.transport.kind {
        OrAdtp::Adtp(adtp) => return Ok(adtp.validate()?),
        OrAdtp::Other(transport) => transport,
    };
    match transport {
        SsTransport::Tcp {
            config: EmptyTransportConfig {},
        } => {}
        SsTransport::TcpPlugObfs { config: opts } => {
            plugin::build_server_obfs(opts.as_ref())?;
        }
        SsTransport::WsPlugV2ray { config: opts } => {
            plugin::build_server_v2ray(opts.as_ref())?;
        }
        SsTransport::TcpPlugSip003 { config: sip } => {
            plugin::build_server_sip003(&sip.plugin, sip.opts.as_ref())?;
        }
    }
    Ok(())
}

fn check_target(host: &str, port: u16) -> Result<()> {
    ensure!(port != 0, "invalid Shadowsocks port");
    ensure!(
        (1..=255).contains(&host.len())
            && !host.contains(|c: char| c.is_control() || c.is_whitespace()),
        "invalid Shadowsocks host"
    );
    Ok(())
}

fn check(target: &Target) -> Result<()> {
    check_target(&target.host.text(), target.port)
}

fn to_address(target: Target) -> Address {
    match target.host {
        Host::Ip(ip) => Address::SocketAddress((ip, target.port).into()),
        Host::Domain(name) => Address::DomainNameAddress(name, target.port),
    }
}

fn from_address(address: &Address) -> Target {
    match address {
        Address::SocketAddress(address) => (*address).into(),
        Address::DomainNameAddress(name, port) => Target::new(name.as_str(), *port),
    }
}

fn inbound_flow(name: &str, source: SocketAddr, target: Target) -> Result<Flow> {
    check(&target)?;
    Ok(Flow::new(target, Origin::new(name, source).user(0)))
}

const SALT_FILTER_SHARDS: usize = 16;
// 16 shards * 2 ping-pong generations * 448 tags = 14,336 salts (>= upstream client 10,000 window).
const SALT_SHARD_GEN_CAP: usize = 448;

#[derive(Default)]
struct TagIdentityHasher(u64);

impl Hasher for TagIdentityHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if let Some(first8) = bytes.first_chunk::<8>() {
            self.0 = u64::from_ne_bytes(*first8);
        } else {
            for &b in bytes {
                self.0 = self.0.rotate_left(8) ^ u64::from(b);
            }
        }
    }
}

type TagSet = HashSet<[u8; 16], BuildHasherDefault<TagIdentityHasher>>;

#[derive(Default)]
struct SaltShard {
    gens: [TagSet; 2],
    current: usize,
}

pub(crate) struct SaltFilter {
    key: [u8; 32],
    shards: [Mutex<SaltShard>; SALT_FILTER_SHARDS],
}

impl SaltFilter {
    pub(crate) fn new() -> Self {
        let mut key = [0u8; 32];
        rand::rng().fill(&mut key);
        Self {
            key,
            shards: std::array::from_fn(|_| Mutex::new(SaltShard::default())),
        }
    }

    #[inline]
    fn digest(&self, salt: &[u8]) -> (usize, [u8; 16]) {
        let hash = blake3::keyed_hash(&self.key, salt);
        let bytes = hash.as_bytes();
        let idx = usize::from(bytes[0]) & (SALT_FILTER_SHARDS - 1);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&bytes[16..32]);
        (idx, tag)
    }

    pub(crate) fn generate_unique(&self, out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        let mut rng = rand::rng();
        loop {
            rng.fill(out);
            if self.check_and_insert(out).is_ok() {
                break;
            }
        }
    }

    pub(crate) fn check_and_insert(&self, salt: &[u8]) -> std::io::Result<()> {
        if salt.is_empty() {
            return Ok(());
        }
        let (idx, tag) = self.digest(salt);
        let mut shard = self.shards[idx].lock().unwrap();
        if shard.gens[0].contains(&tag) || shard.gens[1].contains(&tag) {
            return Err(std::io::Error::other("detected repeated nonce (iv/salt)"));
        }
        let cur = shard.current;
        if shard.gens[cur].len() >= SALT_SHARD_GEN_CAP {
            let next = cur ^ 1;
            shard.gens[next].clear();
            shard.current = next;
        }
        let active = shard.current;
        if shard.gens[active].capacity() == 0 {
            shard.gens[active].reserve(SALT_SHARD_GEN_CAP);
        }
        shard.gens[active].insert(tag);
        Ok(())
    }
}

struct Endpoint {
    context: SharedContext,
    client_replay: Option<Arc<SaltFilter>>,
    config: ServerConfig,
    custom_cipher: Option<(custom_cipher::CustomCipherKind, [u8; 32])>,
    options: ConnectOptions,
    client_plugin: plugin::ClientPlugin,
    adtp: Option<adtp::Client>,
    upstream: Upstream,
}

impl Endpoint {
    fn new(
        role: ServerType,
        config: ServerConfig,
        custom_cipher: Option<(custom_cipher::CustomCipherKind, [u8; 32])>,
    ) -> Self {
        let mut context = Context::new(role);
        context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
        let uses_v1_salt = match custom_cipher {
            Some((kind, _)) => !kind.is_aead_2022() && !kind.is_ss_plain(),
            None => config.method().is_aead() && !config.method().is_aead_2022(),
        };
        let client_replay = (matches!(role, ServerType::Local) && uses_v1_salt)
            .then(|| Arc::new(SaltFilter::new()));
        Self {
            context: Arc::new(context),
            client_replay,
            config,
            custom_cipher,
            options: ConnectOptions::default(),
            client_plugin: plugin::ClientPlugin::None,
            adtp: None,
            upstream: Upstream::default(),
        }
    }

    #[inline]
    pub(crate) fn check_salt_replay(&self, method: CipherKind, salt: &[u8]) -> std::io::Result<()> {
        if let Some(filter) = &self.client_replay {
            filter.check_and_insert(salt)
        } else {
            self.context.check_nonce_replay(method, salt)
        }
    }
}

pub async fn serve(
    listen: SocketAddr,
    name: String,
    kind: &str,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare(listen, name, kind, config, handler).await?.await
}

pub async fn prepare(
    listen: SocketAddr,
    name: String,
    kind: &str,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    prepare_with_perf(listen, name, kind, config, handler, None).await
}

pub async fn prepare_with_perf(
    listen: SocketAddr,
    name: String,
    kind: &str,
    config: Inbound,
    handler: Arc<dyn Handler>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    prepare_with_options(listen, name, kind, config, None, handler, adtp_perf).await
}

pub async fn prepare_with_options(
    listen: SocketAddr,
    name: String,
    kind: &str,
    config: Inbound,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    check_congestion(&config.transport.kind, &config.tcp_congestion)?;
    let (server, custom_cipher) =
        server_config(kind, listen.into(), &config.cipher, &config.password, false)?;
    let (server_plugin, adtp_inbound_cfg) = match config.transport.kind {
        OrAdtp::Adtp(adtp) => {
            let adtp = adtp::server_config(*adtp, adtp_perf)?;
            (plugin::ServerPlugin::None, Some(adtp))
        }
        OrAdtp::Other(transport) => match transport {
            SsTransport::Tcp {
                config: EmptyTransportConfig {},
            } => (plugin::ServerPlugin::None, None),
            SsTransport::TcpPlugObfs { config: opts } => {
                (plugin::build_server_obfs(opts.as_ref())?, None)
            }
            SsTransport::WsPlugV2ray { config: opts } => {
                (plugin::build_server_v2ray(opts.as_ref())?, None)
            }
            SsTransport::TcpPlugSip003 { config: sip } => (
                plugin::build_server_sip003(&sip.plugin, sip.opts.as_ref())?,
                None,
            ),
        },
    };
    ensure!(
        !server_plugin.is_external() || interface.is_none(),
        "external SIP003 plugin does not support interface-name"
    );
    let mut endpoint = Endpoint::new(ServerType::Server, server, custom_cipher);
    endpoint.options.congestion = config.tcp_congestion.map(|c| c.with_name("inbound", &name));
    let endpoint = Arc::new(endpoint);

    let (listener, udp, external_guard) = match adtp_inbound_cfg {
        Some(adtp_cfg) => {
            let adtp_listener = adtp::bind(adtp_cfg, listen, interface).await?;
            // ADTP owns the outer carrier port; UDP traffic is served via UoT over ADTP streams.
            (tcp::SsListener::Adtp(adtp_listener), None, None)
        }
        None => {
            let (listener, udp_bind_addr, external_guard) = if server_plugin.is_external() {
                let internal_listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
                let listener =
                    tfo::bind_listener(internal_listen, config.transport.tfo.for_listener(), None)
                        .await?;
                let internal_addr = listener.local_addr()?;
                let guard = server_plugin.spawn_external(listen, internal_addr)?;
                (listener, listen, guard)
            } else {
                let listener =
                    tfo::bind_listener(listen, config.transport.tfo.for_listener(), interface)
                        .await?;
                let addr = listener.local_addr()?;
                (listener, addr, None)
            };
            let udp = if config.udp {
                Some(calibox_transport::net::bind_udp_with_interface(
                    udp_bind_addr,
                    interface,
                )?)
            } else {
                None
            };
            (tcp::SsListener::Tcp(listener), udp, external_guard)
        }
    };

    Ok(async move {
        let _plugin_guard = external_guard;
        let tcp = tcp::serve(
            listener,
            &name,
            endpoint.clone(),
            server_plugin,
            config.udp,
            handler.clone(),
        );
        let Some(socket) = udp else {
            return tcp.await;
        };
        tokio::try_join!(tcp, udp::serve(socket, &name, endpoint, handler))?;
        Ok(())
    })
}

struct Client {
    endpoint: Arc<Endpoint>,
    udp: bool,
    uot_version: Option<u8>,
    udp_pool: Arc<udp::Pool>,
}

pub fn outbound(kind: &str, config: Proxy) -> Result<Arc<dyn Handler>> {
    outbound_with(kind, config, Upstream::default(), None)
}

pub fn outbound_with(
    kind: &str,
    config: Proxy,
    upstream: Upstream,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
) -> Result<Arc<dyn Handler>> {
    Ok(Arc::new(build_client(kind, config, upstream, adtp_perf)?))
}

fn build_client(
    kind: &str,
    config: Proxy,
    upstream: Upstream,
    adtp_perf: Option<calibox_adtp::AdtpPerf>,
) -> Result<Client> {
    let bind = &upstream.bind;
    check_target(&config.server, config.port)?;
    check_congestion(&config.transport.kind, &config.tcp_congestion)?;
    let uot_version = config.udp_over_tcp.resolve(config.udp_over_tcp_version)?;
    let (client_plugin, adtp) = match config.transport.kind {
        OrAdtp::Adtp(adtp) => {
            let (server, port) = (&config.server, config.port);
            let adtp = adtp::Client::new(server, port, *adtp, adtp_perf, upstream.clone())?;
            (plugin::ClientPlugin::None, Some(adtp))
        }
        OrAdtp::Other(transport) => match transport {
            SsTransport::Tcp {
                config: EmptyTransportConfig {},
            } => (plugin::ClientPlugin::None, None),
            SsTransport::TcpPlugObfs { config: opts } => (
                plugin::build_client_obfs(opts.as_ref(), &config.server, config.port)?,
                None,
            ),
            SsTransport::WsPlugV2ray { config: opts } => (
                plugin::build_client_v2ray(opts.as_ref(), &config.server)?,
                None,
            ),
            SsTransport::TcpPlugSip003 { config: sip } => (
                plugin::build_client_sip003(
                    &sip.plugin,
                    sip.opts.as_ref(),
                    &config.server,
                    config.port,
                    upstream.dialer.is_some(),
                )?,
                None,
            ),
        },
    };
    ensure!(
        !client_plugin.is_external() || bind.is_empty(),
        "external SIP003 plugin does not support interface-name or bind-address"
    );
    let addr = ServerAddr::from((config.server, config.port));
    let (server, custom_cipher) =
        server_config(kind, addr, &config.cipher, &config.password, true)?;
    Ok(Client {
        endpoint: Arc::new(Endpoint {
            options: ConnectOptions {
                tfo: config.transport.tfo,
                congestion: config.tcp_congestion,
                udp_buffer: udp::UDP_BUF_SIZE,
                ..Default::default()
            },
            client_plugin,
            adtp,
            upstream,
            ..Endpoint::new(ServerType::Local, server, custom_cipher)
        }),
        udp: config.udp,
        uot_version,
        udp_pool: Arc::new(udp::Pool::default()),
    })
}

#[async_trait]
impl Handler for Client {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        check(&flow.target)?;
        let addr = to_address(flow.target);
        timeout(SETUP_TIMEOUT, tcp::connect(&self.endpoint, addr)).await?
    }

    async fn exchange(&self, flow: Flow, data: Vec<u8>) -> Result<Vec<u8>> {
        let session = self
            .associate(flow)
            .await?
            .ok_or_else(|| anyhow!("Shadowsocks UDP disabled"))?;
        timeout(
            SETUP_TIMEOUT,
            calibox_transport::udp::exchange(session, data),
        )
        .await?
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        ensure!(self.udp, "Shadowsocks UDP disabled");
        let Flow { target, origin } = flow;
        check(&target)?;
        let session = if let Some(version) = self.uot_version {
            timeout(SETUP_TIMEOUT, uot::connect(&self.endpoint, target, version)).await??
        } else {
            timeout(
                SETUP_TIMEOUT,
                self.udp_pool
                    .associate(self.endpoint.clone(), origin.client, to_address(target)),
            )
            .await??
        };
        Ok(Some(session))
    }

    fn on_network_changed(&self) {
        if let Some(adtp) = &self.endpoint.adtp {
            adtp.on_network_changed();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    struct NoopHandler;

    #[async_trait]
    impl Handler for NoopHandler {
        async fn connect(&self, _flow: Flow) -> Result<Stream> {
            bail!("noop")
        }

        async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn h11_ss_adtp_perf_inherit_rejects_inverted_windows_on_inbound_and_outbound() {
        use calibox_adtp::{AdtpPerf, PerfProfile};

        let ss_key = base64::engine::general_purpose::STANDARD.encode([0x33u8; 16]);
        let psk = "44".repeat(32);
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();

        // Case 1: global max-throughput (stream_window=4 MiB) + small node conn-window (2 MiB)
        let global_max = AdtpPerf::from_profile(PerfProfile::MaxThroughput);
        let inb_small_conn: Inbound = serde_json::from_value(serde_json::json!({
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
            "transport": {
                "type": "adtp-udp",
                "config": {
                    "psks": [psk],
                    "perf": { "conn-window": 2 * 1024 * 1024 }
                }
            }
        }))
        .unwrap();
        assert!(
            prepare_with_perf(
                listen,
                "ss-in".into(),
                "ss2022",
                inb_small_conn,
                Arc::new(NoopHandler),
                Some(global_max),
            )
            .await
            .is_err(),
            "SS inbound must reject stream_window > conn_window after inherit_defaults_from(max-throughput)"
        );

        for server in ["127.0.0.1", "adtp.example.test"] {
            let out_small_conn: Proxy = serde_json::from_value(serde_json::json!({
                "server": server,
                "port": 443,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": ss_key,
                "transport": {
                    "type": "adtp-udp",
                    "config": {
                        "psk": psk,
                        "perf": { "conn-window": 2 * 1024 * 1024 }
                    }
                }
            }))
            .unwrap();
            assert!(
                outbound_with(
                    "ss2022",
                    out_small_conn,
                    Upstream::default(),
                    Some(global_max)
                )
                .is_err(),
                "SS outbound ({server}) must reject stream_window > conn_window after inherit_defaults_from(max-throughput)"
            );
        }

        // Case 2: global low-memory (conn_window=1 MiB) + large node stream-window (2 MiB)
        let global_low = AdtpPerf::from_profile(PerfProfile::LowMemory);
        let inb_large_stream: Inbound = serde_json::from_value(serde_json::json!({
            "cipher": "2022-blake3-aes-128-gcm",
            "password": ss_key,
            "transport": {
                "type": "adtp-udp",
                "config": {
                    "psks": [psk],
                    "perf": { "stream-window": 2 * 1024 * 1024 }
                }
            }
        }))
        .unwrap();
        assert!(
            prepare_with_perf(
                listen,
                "ss-in".into(),
                "ss2022",
                inb_large_stream,
                Arc::new(NoopHandler),
                Some(global_low),
            )
            .await
            .is_err(),
            "SS inbound must reject stream_window > conn_window after inherit_defaults_from(low-memory)"
        );

        for server in ["127.0.0.1", "adtp.example.test"] {
            let out_large_stream: Proxy = serde_json::from_value(serde_json::json!({
                "server": server,
                "port": 443,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": ss_key,
                "transport": {
                    "type": "adtp-udp",
                    "config": {
                        "psk": psk,
                        "perf": { "stream-window": 2 * 1024 * 1024 }
                    }
                }
            }))
            .unwrap();
            assert!(
                outbound_with(
                    "ss2022",
                    out_large_stream,
                    Upstream::default(),
                    Some(global_low)
                )
                .is_err(),
                "SS outbound ({server}) must reject stream_window > conn_window after inherit_defaults_from(low-memory)"
            );
        }
    }

    #[tokio::test]
    async fn m4_ss_tfo_bind_listener_works_cleanly_with_tfo_false() -> Result<()> {
        let listener =
            tfo::bind_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), false, None).await?;
        let addr = listener.local_addr()?;
        assert_eq!(addr.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(addr.port(), 0);

        let connect_fut = tokio::net::TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client, (server, _)) = tokio::try_join!(connect_fut, accept_fut)?;
        assert_eq!(client.peer_addr()?, addr);
        assert_eq!(server.local_addr()?, addr);
        Ok(())
    }

    #[test]
    fn adtp_udp_over_tcp_version_alone_does_not_enable_uot() {
        let ss_key = base64::engine::general_purpose::STANDARD.encode([0x22u8; 16]);
        let psk = "33".repeat(32);

        let resolve_uot = |extra: serde_json::Value, is_adtp: bool| -> Result<Option<u8>> {
            let mut obj = serde_json::json!({
                "server": "127.0.0.1",
                "port": 443,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": ss_key,
                "allow-udp": true,
            });
            if is_adtp {
                obj["transport"] = serde_json::json!({
                    "type": "adtp-udp",
                    "config": { "psk": psk }
                });
            }
            if let Some(map) = extra.as_object() {
                for (k, v) in map {
                    obj[k] = v.clone();
                }
            }
            let proxy: Proxy = serde_json::from_value(obj)?;
            let client = build_client("ss2022", proxy, Upstream::default(), None)?;
            Ok(client.uot_version)
        };

        for is_adtp in [true, false] {
            // Omitted udp-over-tcp + udp-over-tcp-version alone must NOT enable UoT
            assert_eq!(resolve_uot(serde_json::json!({}), is_adtp).unwrap(), None);
            assert_eq!(
                resolve_uot(serde_json::json!({ "udp-over-tcp-version": 1 }), is_adtp).unwrap(),
                None
            );
            assert_eq!(
                resolve_uot(serde_json::json!({ "udp-over-tcp-version": 2 }), is_adtp).unwrap(),
                None
            );
            assert_eq!(
                resolve_uot(
                    serde_json::json!({ "udp-over-tcp": false, "udp-over-tcp-version": 2 }),
                    is_adtp
                )
                .unwrap(),
                None
            );
            assert_eq!(
                resolve_uot(
                    serde_json::json!({
                        "udp-over-tcp": { "enabled": false, "version": 1 },
                        "udp-over-tcp-version": 2
                    }),
                    is_adtp
                )
                .unwrap(),
                None
            );

            // When UoT is enabled, udp-over-tcp-version takes precedence
            assert_eq!(
                resolve_uot(serde_json::json!({ "udp-over-tcp": true }), is_adtp).unwrap(),
                Some(2)
            );
            assert_eq!(
                resolve_uot(
                    serde_json::json!({ "udp-over-tcp": true, "udp-over-tcp-version": 1 }),
                    is_adtp
                )
                .unwrap(),
                Some(1)
            );
            assert_eq!(
                resolve_uot(
                    serde_json::json!({ "udp-over-tcp": 2, "udp-over-tcp-version": 1 }),
                    is_adtp
                )
                .unwrap(),
                Some(1)
            );
            assert_eq!(
                resolve_uot(
                    serde_json::json!({
                        "udp-over-tcp": { "enabled": true, "version": 1 },
                        "udp-over-tcp-version": 2
                    }),
                    is_adtp
                )
                .unwrap(),
                Some(2)
            );

            // Invalid version is rejected even when UoT is disabled
            assert!(
                resolve_uot(serde_json::json!({ "udp-over-tcp-version": 3 }), is_adtp).is_err()
            );
        }
    }
}

#[doc(hidden)]
pub mod fuzz {
    use super::*;
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => None,
        }
    }

    pub fn fuzz_wire(data: &[u8]) {
        let mut address = data;
        let _ = poll_once(calibox_transport::AddressFormat::SOCKS.read(&mut address));

        for with_addr in [false, true] {
            let mut rest = data;
            for _ in 0..16 {
                match uot::try_parse_frame(rest, with_addr) {
                    Ok(Some((consumed, _, _))) if consumed > 0 && consumed <= rest.len() => {
                        rest = &rest[consumed..];
                    }
                    _ => break,
                }
            }
        }
    }
}
