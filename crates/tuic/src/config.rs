//! Configuration structures, flexible duration/size deserializers,
//! QUIC transport config, and rustls TLS config builders for TUIC v5.

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use calibox_transport::tls::ServerTls;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, prelude::FromDer};

pub const DEFAULT_HEARTBEAT: Duration = Duration::from_secs(10);
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 1024;
pub const DEFAULT_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
pub const DEFAULT_CONNECTION_RECEIVE_WINDOW: u32 = 20 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UdpRelayMode {
    #[default]
    Native,
    Quic,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum CongestionControl {
    #[default]
    #[serde(rename = "cubic")]
    Cubic,
    #[serde(rename = "bbr")]
    Bbr,
    #[serde(rename = "new_reno")]
    NewReno,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ClientTls {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub disable_cert_verify: bool,
    #[serde(default)]
    pub disable_sni: bool,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub ca: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub pin_sha256: Option<Vec<String>>,
    #[serde(default)]
    pub client_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub client_key_file: Option<PathBuf>,
    #[serde(default)]
    pub client_cert: Option<Vec<String>>,
    #[serde(default)]
    pub client_key: Option<Vec<String>>,
    #[serde(default)]
    pub ech_config: Option<String>,
}

fn deserialize_string_or_vec<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<OneOrMany>::deserialize(d)? {
        None => None,
        Some(OneOrMany::One(s)) => Some(vec![s]),
        Some(OneOrMany::Many(v)) => Some(v),
    })
}

/// TUIC allows a user without a password, which is written by leaving it out.
/// An empty value is more likely a mistake, and `users` rejects it as well.
fn deserialize_password<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    let password = String::deserialize(d)?;
    if password.trim().is_empty() {
        return Err(serde::de::Error::custom("tuic password is empty"));
    }
    Ok(password)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct User {
    #[serde(default)]
    pub name: Option<String>,
    pub uuid: String,
    #[serde(default, deserialize_with = "deserialize_password")]
    pub password: String,
}

impl User {
    pub fn parse_uuid(&self) -> Result<Uuid> {
        Uuid::parse_str(self.uuid.trim())
            .with_context(|| format!("invalid tuic user uuid: {:?}", self.uuid))
    }
}

/// What the TUIC protocol does not describe. Both ends have to be calibox.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Ext {
    /// See [`crate::early`].
    pub send_earlydata: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    #[serde(default, deserialize_with = "deserialize_password")]
    pub password: String,
    #[serde(default)]
    pub tls: ClientTls,
    #[serde(default = "default_true")]
    pub allow_udp: bool,
    #[serde(default)]
    pub udp_relay_mode: Option<UdpRelayMode>,
    #[serde(default)]
    pub udp_over_stream: bool,
    #[serde(default)]
    pub udp_over_stream_version: Option<u8>,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    #[serde(default)]
    pub ext: Ext,
    #[serde(
        default = "default_heartbeat",
        deserialize_with = "deserialize_duration_opt"
    )]
    pub heartbeat: Option<Duration>,
    #[serde(default, deserialize_with = "deserialize_duration_opt")]
    pub idle_timeout: Option<Duration>,
    #[serde(default, deserialize_with = "deserialize_duration_opt")]
    pub keep_alive_period: Option<Duration>,
    #[serde(default, deserialize_with = "deserialize_bytes_u32_opt")]
    pub stream_receive_window: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_bytes_u32_opt")]
    pub connection_receive_window: Option<u32>,
    #[serde(default)]
    pub max_concurrent_streams: Option<u32>,
    #[serde(default)]
    pub initial_packet_size: Option<u16>,
    #[serde(default)]
    pub disable_path_mtu_discovery: bool,
}

impl Proxy {
    pub fn check(&self) -> Result<()> {
        if self.server.trim().is_empty() {
            bail!("tuic server is empty");
        }
        if self.port == 0 {
            bail!("tuic port must be non-zero");
        }
        Uuid::parse_str(self.uuid.trim())
            .with_context(|| format!("invalid tuic uuid: {:?}", self.uuid))?;
        if self.udp_over_stream && self.udp_relay_mode.is_some() {
            bail!("udp-over-stream conflicts with udp-relay-mode");
        }
        if let Some(ver) = self.udp_over_stream_version
            && !matches!(ver, 1 | 2)
        {
            bail!("unsupported tuic udp-over-stream-version: {ver}");
        }
        Ok(())
    }

    pub fn parsed_uuid(&self) -> Result<Uuid> {
        Uuid::parse_str(self.uuid.trim())
            .with_context(|| format!("invalid tuic uuid: {:?}", self.uuid))
    }

    pub fn effective_udp_relay_mode(&self) -> UdpRelayMode {
        self.udp_relay_mode.unwrap_or_default()
    }

    pub fn effective_uot_version(&self) -> u8 {
        self.udp_over_stream_version.unwrap_or(2)
    }

    pub fn effective_heartbeat(&self) -> Duration {
        self.heartbeat.unwrap_or(DEFAULT_HEARTBEAT)
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    pub users: Vec<User>,
    pub tls: ServerTls,
    #[serde(default = "default_true")]
    pub allow_udp: bool,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    #[serde(
        default = "default_auth_timeout",
        deserialize_with = "deserialize_duration_opt"
    )]
    pub auth_timeout: Option<Duration>,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    #[serde(default)]
    pub ext: Ext,
    #[serde(
        default = "default_heartbeat",
        deserialize_with = "deserialize_duration_opt"
    )]
    pub heartbeat: Option<Duration>,
    #[serde(
        default = "default_udp_idle_timeout",
        deserialize_with = "deserialize_duration_opt"
    )]
    pub udp_idle_timeout: Option<Duration>,
    #[serde(default, deserialize_with = "deserialize_duration_opt")]
    pub idle_timeout: Option<Duration>,
    #[serde(default, deserialize_with = "deserialize_duration_opt")]
    pub keep_alive_period: Option<Duration>,
    #[serde(default, deserialize_with = "deserialize_bytes_u32_opt")]
    pub stream_receive_window: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_bytes_u32_opt")]
    pub connection_receive_window: Option<u32>,
    #[serde(default)]
    pub max_concurrent_streams: Option<u32>,
    #[serde(default)]
    pub initial_packet_size: Option<u16>,
    #[serde(default)]
    pub disable_path_mtu_discovery: bool,
}

impl Inbound {
    pub fn early_data(&self) -> bool {
        self.zero_rtt_handshake || self.ext.send_earlydata
    }

    pub fn check(&self) -> Result<()> {
        if self.users.is_empty() {
            bail!("tuic inbound requires at least one user");
        }
        let mut seen = HashSet::new();
        for user in &self.users {
            let id = user.parse_uuid()?;
            if !seen.insert(id) {
                bail!("duplicate tuic user uuid: {id}");
            }
        }
        if self.tls.certs.is_empty() {
            bail!("tuic inbound requires TLS certificate configuration");
        }
        let _ = build_server_tls(&self.tls, self.early_data())?;
        let _ = build_transport_config(&QuicTuning::from_inbound(self))?;
        Ok(())
    }

    pub fn effective_auth_timeout(&self) -> Duration {
        self.auth_timeout.unwrap_or(DEFAULT_AUTH_TIMEOUT)
    }

    pub fn effective_udp_idle_timeout(&self) -> Duration {
        self.udp_idle_timeout.unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT)
    }
}

fn default_true() -> bool {
    true
}

fn default_heartbeat() -> Option<Duration> {
    Some(DEFAULT_HEARTBEAT)
}

fn default_auth_timeout() -> Option<Duration> {
    Some(DEFAULT_AUTH_TIMEOUT)
}

fn default_udp_idle_timeout() -> Option<Duration> {
    Some(DEFAULT_UDP_IDLE_TIMEOUT)
}

#[derive(Clone, Debug, Default)]
pub struct QuicTuning {
    pub congestion_control: CongestionControl,
    pub idle_timeout: Option<Duration>,
    pub keep_alive_period: Option<Duration>,
    pub stream_receive_window: Option<u32>,
    pub connection_receive_window: Option<u32>,
    pub max_concurrent_streams: Option<u32>,
    pub initial_packet_size: Option<u16>,
    pub disable_path_mtu_discovery: bool,
}

impl QuicTuning {
    pub fn from_proxy(p: &Proxy) -> Self {
        Self {
            congestion_control: p.congestion_control,
            idle_timeout: p.idle_timeout,
            keep_alive_period: p.keep_alive_period,
            stream_receive_window: p.stream_receive_window,
            connection_receive_window: p.connection_receive_window,
            max_concurrent_streams: p.max_concurrent_streams,
            initial_packet_size: p.initial_packet_size,
            disable_path_mtu_discovery: p.disable_path_mtu_discovery,
        }
    }

    pub fn from_inbound(i: &Inbound) -> Self {
        Self {
            congestion_control: i.congestion_control,
            idle_timeout: i.idle_timeout,
            keep_alive_period: i.keep_alive_period,
            stream_receive_window: i.stream_receive_window,
            connection_receive_window: i.connection_receive_window,
            max_concurrent_streams: i.max_concurrent_streams,
            initial_packet_size: i.initial_packet_size,
            disable_path_mtu_discovery: i.disable_path_mtu_discovery,
        }
    }
}

pub fn build_transport_config(tuning: &QuicTuning) -> Result<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();

    let idle = tuning.idle_timeout.unwrap_or(DEFAULT_IDLE_TIMEOUT);
    ensure!(
        idle >= Duration::from_secs(1),
        "tuic idle-timeout must be at least 1s"
    );
    let max_idle = quinn::IdleTimeout::try_from(idle)
        .with_context(|| format!("invalid tuic idle timeout: {idle:?}"))?;
    cfg.max_idle_timeout(Some(max_idle));

    if let Some(ka) = tuning.keep_alive_period {
        cfg.keep_alive_interval(if ka.is_zero() { None } else { Some(ka) });
    }

    let max_streams = tuning
        .max_concurrent_streams
        .unwrap_or(DEFAULT_MAX_CONCURRENT_STREAMS);
    ensure!(
        max_streams != 0,
        "tuic max-concurrent-streams must not be 0"
    );
    cfg.max_concurrent_bidi_streams(max_streams.into());
    cfg.max_concurrent_uni_streams(max_streams.into());

    let stream_win = tuning
        .stream_receive_window
        .unwrap_or(DEFAULT_STREAM_RECEIVE_WINDOW);
    let conn_win = tuning
        .connection_receive_window
        .unwrap_or(DEFAULT_CONNECTION_RECEIVE_WINDOW);
    ensure!(
        stream_win != 0 && conn_win != 0,
        "tuic receive windows must not be 0"
    );
    cfg.stream_receive_window(stream_win.into());
    cfg.receive_window(conn_win.into());
    cfg.send_window(conn_win as u64);

    if let Some(mtu) = tuning.initial_packet_size {
        cfg.initial_mtu(mtu.max(1200));
    }
    if tuning.disable_path_mtu_discovery {
        cfg.mtu_discovery_config(None);
    }

    match tuning.congestion_control {
        CongestionControl::Cubic => {
            cfg.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
        }
        CongestionControl::Bbr => {
            cfg.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        CongestionControl::NewReno => {
            cfg.congestion_controller_factory(
                Arc::new(quinn::congestion::NewRenoConfig::default()),
            );
        }
    }

    // Enable RFC 9221 unreliable datagrams for native UDP mode and heartbeats.
    cfg.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    cfg.datagram_send_buffer_size(4 * 1024 * 1024);

    Ok(cfg)
}

#[derive(Debug)]
struct InsecureCertVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedCertVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<[u8; 32]>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let hash = Sha256::digest(end_entity.as_ref());
        let matched = self
            .pins
            .iter()
            .any(|p| bool::from(p.as_slice().ct_eq(hash.as_slice())));
        if !matched {
            return Err(rustls::Error::General(
                "tuic server certificate pin-sha256 mismatch".into(),
            ));
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn parse_pins(pins: &[String]) -> Result<Vec<[u8; 32]>> {
    let mut out = Vec::with_capacity(pins.len());
    for pin in pins {
        let trimmed = pin.trim();
        let trimmed = trimmed
            .strip_prefix("sha256/")
            .or_else(|| trimmed.strip_prefix("sha256:"))
            .unwrap_or(trimmed);
        let hex: String = trimmed
            .chars()
            .filter(|c| *c != ':' && !c.is_ascii_whitespace())
            .collect();
        if hex.len() != 64 {
            bail!(
                "invalid tuic pin-sha256 length: expected 64 hex chars, got {}",
                hex.len()
            );
        }
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|e| anyhow::anyhow!("invalid tuic pin-sha256 hex: {e}"))?;
        }
        out.push(bytes);
    }
    Ok(out)
}

pub fn build_client_tls(
    tls: &ClientTls,
    zero_rtt: bool,
) -> Result<quinn::crypto::rustls::QuicClientConfig> {
    calibox_transport::tls::check_ca(
        tls.ca_file.is_some(),
        tls.ca.is_some(),
        tls.disable_cert_verify,
    )?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let client_auth = load_optional_client_auth(tls)?;

    let inner_verifier: Arc<dyn ServerCertVerifier> = if tls.disable_cert_verify {
        Arc::new(InsecureCertVerifier(Arc::clone(&provider)))
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(ca_file) = &tls.ca_file {
            for cert in load_certs_from_file(ca_file)? {
                roots.add(cert).context("add ca_file cert to root store")?;
            }
        }
        if let Some(ca_list) = &tls.ca {
            let joined = ca_list.join("\n");
            for cert in load_certs_from_bytes(joined.as_bytes())? {
                roots
                    .add(cert)
                    .context("add inline ca cert to root store")?;
            }
        }
        if roots.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .context("build tuic webpki server verifier")?
    };

    let verifier: Arc<dyn ServerCertVerifier> =
        if let Some(pins) = tls.pin_sha256.as_ref().filter(|p| !p.is_empty()) {
            let normalized = parse_pins(pins)?;
            Arc::new(PinnedCertVerifier {
                inner: inner_verifier,
                pins: normalized,
            })
        } else {
            inner_verifier
        };

    let builder = ClientConfig::builder_with_provider(provider);
    let builder = if let Some(raw_ech) = tls.ech_config.as_ref().filter(|s| !s.trim().is_empty()) {
        let cleaned: String = raw_ech
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .context("invalid tuic ech-config base64")?;
        let ech_bytes = rustls::pki_types::EchConfigListBytes::from(decoded);
        let ech = rustls::client::EchConfig::new(ech_bytes, aws_lc_rs::hpke::ALL_SUPPORTED_SUITES)
            .context("invalid tuic ech-config")?;
        builder
            .with_ech(rustls::client::EchMode::Enable(ech))
            .context("enable tuic ech")?
    } else {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("build rustls tls1.3 client config")?
    };

    let with_verifier = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let mut cfg = match client_auth {
        Some((certs, key)) => with_verifier
            .with_client_auth_cert(certs, key)
            .context("set tuic client auth cert")?,
        None => with_verifier.with_no_client_auth(),
    };

    // Match sing-box / sing-quic: only set ALPN when explicitly configured.
    if let Some(alpn) = &tls.alpn {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    if tls.disable_sni {
        cfg.enable_sni = false;
    }
    cfg.enable_early_data = zero_rtt;

    quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
        .context("convert rustls ClientConfig to QuicClientConfig")
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum SniPattern {
    Exact(String),
    Wildcard(String),
}

fn parse_sni_pattern(raw: &str) -> Result<SniPattern> {
    ensure!(
        !raw.is_empty() && !raw.chars().any(|c| c.is_whitespace() || c.is_control()),
        "invalid tuic TLS server name"
    );
    let normalized = raw.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = normalized.strip_prefix("*.") {
        ensure!(
            !suffix.is_empty()
                && !suffix.contains('*')
                && !suffix.starts_with('.')
                && !suffix.ends_with('.')
                && !suffix.contains(".."),
            "invalid tuic TLS wildcard server name"
        );
        Ok(SniPattern::Wildcard(suffix.to_owned()))
    } else {
        ensure!(
            !normalized.is_empty()
                && !normalized.contains('*')
                && !normalized.starts_with('.')
                && !normalized.ends_with('.')
                && !normalized.contains(".."),
            "invalid tuic TLS server name"
        );
        Ok(SniPattern::Exact(normalized))
    }
}

fn extract_cert_sni_patterns(leaf_der: &[u8]) -> Result<Vec<SniPattern>> {
    let (_, cert) =
        X509Certificate::from_der(leaf_der).context("invalid tuic leaf X.509 certificate")?;
    let mut patterns = Vec::new();
    let mut seen = HashSet::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .context("invalid tuic certificate SAN extension")?
    {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name
                && let Ok(pattern) = parse_sni_pattern(dns)
                && seen.insert(pattern.clone())
            {
                patterns.push(pattern);
            }
        }
    }
    if patterns.is_empty() {
        for cn in cert.subject().iter_common_name() {
            if let Ok(raw) = cn.as_str()
                && let Ok(pattern) = parse_sni_pattern(raw)
                && seen.insert(pattern.clone())
            {
                patterns.push(pattern);
            }
        }
    }
    Ok(patterns)
}

#[derive(Debug)]
struct SniCertResolver {
    default: Arc<CertifiedKey>,
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: HashMap<String, Arc<CertifiedKey>>,
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let normalized = sni.trim_end_matches('.').to_ascii_lowercase();
            if let Some(cert) = self.exact.get(&normalized) {
                return Some(cert.clone());
            }
            if let Some((_, suffix)) = normalized.split_once('.')
                && let Some(cert) = self.wildcards.get(suffix)
            {
                return Some(cert.clone());
            }
        }
        Some(self.default.clone())
    }
}

pub fn build_server_tls(
    tls: &ServerTls,
    zero_rtt: bool,
) -> Result<quinn::crypto::rustls::QuicServerConfig> {
    tls.check_client_ca()?;
    ensure!(
        !tls.certs.is_empty(),
        "tuic server tls requires at least one certificate"
    );
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut default = None;
    let mut exact = HashMap::new();
    let mut wildcards = HashMap::new();

    for pair in &tls.certs {
        let certs = load_cert_source(pair.cert_file.as_deref(), pair.cert.as_deref())?;
        let key = load_key_source(pair.key_file.as_deref(), pair.key.as_deref())?;
        let certified = Arc::new(
            CertifiedKey::from_der(certs, key, &provider)
                .context("invalid tuic server certificate or private key")?,
        );
        if default.is_none() {
            default = Some(certified.clone());
        }
        let patterns = if let Some(explicit) = &pair.server_names {
            let mut out = Vec::with_capacity(explicit.len());
            for name in explicit {
                out.push(parse_sni_pattern(name)?);
            }
            out
        } else {
            extract_cert_sni_patterns(certified.cert[0].as_ref())?
        };
        for pat in patterns {
            match pat {
                SniPattern::Exact(name) => {
                    exact.entry(name).or_insert_with(|| certified.clone());
                }
                SniPattern::Wildcard(suffix) => {
                    wildcards.entry(suffix).or_insert_with(|| certified.clone());
                }
            }
        }
    }

    let resolver = Arc::new(SniCertResolver {
        default: default.expect("non-empty certs"),
        exact,
        wildcards,
    });

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("build rustls tls1.3 server config")?;

    let mut cfg = if tls.client_ca_file.is_some() || tls.client_ca.is_some() {
        let mut roots = RootCertStore::empty();
        if let Some(ca_file) = &tls.client_ca_file {
            for cert in load_certs_from_file(ca_file)? {
                roots.add(cert).context("add client_ca_file cert")?;
            }
        }
        if let Some(ca_list) = &tls.client_ca {
            let joined = ca_list.join("\n");
            for cert in load_certs_from_bytes(joined.as_bytes())? {
                roots.add(cert).context("add inline client_ca cert")?;
            }
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("build client cert verifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver)
    } else {
        builder.with_no_client_auth().with_cert_resolver(resolver)
    };

    // Match sing-box / sing-quic: only set ALPN when explicitly configured.
    if let Some(alpn) = &tls.alpn {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    if zero_rtt {
        cfg.max_early_data_size = u32::MAX;
        // Early data needs sessions that the server remembers, and each is used once.
        cfg.session_storage =
            rustls::server::ServerSessionMemoryCache::new(crate::early::MAX_TICKETS);
    }

    quinn::crypto::rustls::QuicServerConfig::try_from(cfg)
        .context("convert rustls ServerConfig to QuicServerConfig")
}

fn load_cert_source(
    file: Option<&Path>,
    inline: Option<&[String]>,
) -> Result<Vec<CertificateDer<'static>>> {
    match (file, inline) {
        (Some(path), None) => load_certs_from_file(path),
        (None, Some(lines)) => load_certs_from_bytes(lines.join("\n").as_bytes()),
        (Some(_), Some(_)) => bail!("tuic cert-file and cert are mutually exclusive"),
        (None, None) => bail!("tuic server certificate missing cert-file and cert"),
    }
}

fn load_key_source(
    file: Option<&Path>,
    inline: Option<&[String]>,
) -> Result<PrivateKeyDer<'static>> {
    match (file, inline) {
        (Some(path), None) => load_key_from_file(path),
        (None, Some(lines)) => load_key_from_bytes(lines.join("\n").as_bytes()),
        (Some(_), Some(_)) => bail!("tuic key-file and key are mutually exclusive"),
        (None, None) => bail!("tuic server certificate missing key-file and key"),
    }
}

fn load_optional_client_auth(
    tls: &ClientTls,
) -> Result<Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>> {
    let cert = if let Some(lines) = &tls.client_cert {
        Some(load_certs_from_bytes(lines.join("\n").as_bytes())?)
    } else if let Some(path) = &tls.client_cert_file {
        Some(load_certs_from_file(path)?)
    } else {
        None
    };

    let key = if let Some(lines) = &tls.client_key {
        Some(load_key_from_bytes(lines.join("\n").as_bytes())?)
    } else if let Some(path) = &tls.client_key_file {
        Some(load_key_from_file(path)?)
    } else {
        None
    };

    match (cert, key) {
        (Some(c), Some(k)) => Ok(Some((c, k))),
        (None, None) => Ok(None),
        _ => bail!("tuic client cert and key must both be specified"),
    }
}

fn load_certs_from_file(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let data = fs::read(path).with_context(|| format!("read certificate file {path:?}"))?;
    load_certs_from_bytes(&data)
}

fn load_certs_from_bytes(data: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(data)
        .collect::<std::result::Result<_, _>>()
        .context("parse PEM certificates")?;
    if certs.is_empty() {
        bail!("no certificates found in PEM data");
    }
    Ok(certs)
}

fn load_key_from_file(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let data = fs::read(path).with_context(|| format!("read private key file {path:?}"))?;
    load_key_from_bytes(&data)
}

fn load_key_from_bytes(data: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(data).context("parse PEM private key")
}

/// Parse Go-style duration strings like `"10s"`, `"1m30s"`, `"500ms"`, `"2h"`, or integer seconds.
pub fn parse_duration_str(input: &str) -> Result<Duration> {
    let mut s = input.trim();
    if s.is_empty() {
        bail!("empty duration string");
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(Duration::from_secs(secs));
    }
    let mut total_nanos: u128 = 0;
    while !s.is_empty() {
        let num_end = s
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(s.len());
        if num_end == 0 {
            bail!("invalid duration '{input}'");
        }
        let val: f64 = s[..num_end]
            .parse()
            .with_context(|| format!("invalid duration number in '{input}'"))?;
        if !val.is_finite() || val < 0.0 {
            bail!("duration must be non-negative finite number");
        }
        s = &s[num_end..];
        let unit_end = s
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(s.len());
        let unit = s[..unit_end].trim();
        s = &s[unit_end..];
        let mult: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" | "" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3_600.0 * 1_000_000_000.0,
            other => bail!("unsupported duration unit: {other:?}"),
        };
        total_nanos += (val * mult) as u128;
    }
    let secs = (total_nanos / 1_000_000_000) as u64;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}

/// Parse flexible byte-size strings like `"8MiB"`, `"16MB"`, `"64KiB"`, or raw integers.
pub fn parse_bytes_u32(s: &str) -> Result<u32> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty byte size string");
    }
    if let Ok(n) = s.parse::<u64>() {
        return u32::try_from(n).context("byte size exceeds u32::MAX");
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .context("invalid byte size format")?;
    let (num_s, unit) = s.split_at(split);
    let num: f64 = num_s
        .parse()
        .with_context(|| format!("invalid byte size number: {num_s:?}"))?;
    if !num.is_finite() || num < 0.0 {
        bail!("byte size must be non-negative finite number");
    }
    let mul: f64 = match unit.trim().to_ascii_lowercase().as_str() {
        "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "ki" | "kib" => 1024.0,
        "m" | "mb" => 1_000_000.0,
        "mi" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" => 1_000_000_000.0,
        "gi" | "gib" => 1024.0 * 1024.0 * 1024.0,
        other => bail!("unsupported byte size unit: {other:?}"),
    };
    let val = (num * mul).round();
    if val > u32::MAX as f64 {
        bail!("byte size exceeds u32::MAX: {s}");
    }
    Ok(val as u32)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DurationInput {
    Seconds(u64),
    Text(String),
}

fn deserialize_duration_opt<'de, D>(de: D) -> std::result::Result<Option<Duration>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<DurationInput>::deserialize(de)?;
    match opt {
        None => Ok(None),
        Some(DurationInput::Seconds(s)) => Ok(Some(Duration::from_secs(s))),
        Some(DurationInput::Text(t)) => {
            if t.trim().is_empty() {
                Ok(None)
            } else {
                parse_duration_str(&t)
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BytesInput {
    Raw(u32),
    Text(String),
}

fn deserialize_bytes_u32_opt<'de, D>(de: D) -> std::result::Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<BytesInput>::deserialize(de)?;
    match opt {
        None => Ok(None),
        Some(BytesInput::Raw(v)) => Ok(Some(v)),
        Some(BytesInput::Text(t)) => parse_bytes_u32(&t)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}
