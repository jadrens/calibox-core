// SPDX-License-Identifier: GPL-3.0-or-later
// Configuration types and TLS helpers for Sudoku v2 (tsudoku).

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use calibox_transport::net::{Congestion, HappyEyeballsOptions, Tfo, deserialize_congestion};
use quinn::crypto::rustls::QuicClientConfig;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientHelloAdvertisedSupportedGroups, ClientHelloAdvertisedSupportedVersions,
    ClientHelloCertificateCompressionAlgorithms, ClientHelloCipherSuites, ClientHelloContext,
    ClientHelloCustomizer, ClientHelloExactExtension, ClientHelloExactExtensions,
    ClientHelloExtensionOrder, ClientHelloExtensionPlan, ClientHelloKeySharePlan, ClientHelloPlan,
    ClientHelloRawExtension, ClientHelloRawExtensions, ClientHelloSupportedGroups,
    ClientHelloSupportedVersions, WebPkiServerVerifier,
};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::version::TLS13;
use rustls::{
    CertificateCompressionAlgorithm, CipherSuite, ClientConfig, DigitallySignedStruct,
    Error as RustlsError, NamedGroup, RootCertStore, SignatureScheme,
};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::codec::Layout;
use crate::handshake::{ClientHandshake, ServerHandshake};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UdpMode {
    #[default]
    On,
    Off,
    Force,
}

impl UdpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Force => "force",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TableType {
    #[default]
    PreferAscii,
    PreferEntropy,
}

impl TableType {
    pub fn layout(self) -> Layout {
        match self {
            Self::PreferAscii => Layout::Dense,
            Self::PreferEntropy => Layout::LowEntropy,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HttpMaskOutbound {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HttpMaskInbound {
    #[serde(default = "default_true")]
    pub enable: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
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

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    pub private_key: String,
    pub server_key: String,
    #[serde(default)]
    pub padding_rate: f64,
    #[serde(default)]
    pub udp_mode: UdpMode,
    #[serde(default = "default_conns")]
    pub conns: usize,
    #[serde(default)]
    pub table_type: TableType,
    #[serde(default)]
    pub httpmask: Option<HttpMaskOutbound>,
    #[serde(default)]
    pub tls: ClientTls,
    #[serde(default = "default_true")]
    pub allow_udp: bool,
    #[serde(default, rename = "tfo")]
    pub tfo: Tfo,
    #[serde(default)]
    pub happy_eyeballs: HappyEyeballsOptions,
    #[serde(
        default,
        rename = "tcp-congestion",
        deserialize_with = "deserialize_congestion"
    )]
    pub congestion: Option<Congestion>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("private_key", &"<redacted>")
            .field("server_key", &self.server_key)
            .field("padding_rate", &self.padding_rate)
            .field("udp_mode", &self.udp_mode)
            .field("conns", &self.conns)
            .field("table_type", &self.table_type)
            .field("httpmask", &self.httpmask)
            .field("allow_udp", &self.allow_udp)
            .finish()
    }
}

impl Proxy {
    pub fn httpmask_enabled(&self) -> bool {
        self.httpmask.as_ref().is_some_and(|m| m.enable)
    }

    pub fn effective_http_host(&self) -> String {
        if let Some(hm) = &self.httpmask
            && let Some(h) = hm.host.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            return h.to_owned();
        }
        let default_port = if self.httpmask.as_ref().is_some_and(|m| m.tls) {
            443
        } else {
            80
        };
        let host_fmt = if self.server.contains(':') && !self.server.starts_with('[') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        };
        if self.port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }

    pub fn effective_sni(&self) -> String {
        if let Some(sni) = self
            .tls
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return sni.to_owned();
        }
        if let Some(hm) = &self.httpmask
            && let Some(h) = hm.host.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            return strip_host_port(h).to_owned();
        }
        self.server.trim_matches(['[', ']']).to_owned()
    }

    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.server.trim().is_empty() && self.port != 0,
            "sudoku outbound requires non-empty server and non-zero port"
        );
        ensure!(
            self.padding_rate.is_finite() && (0.0..=1.0).contains(&self.padding_rate),
            "sudoku outbound padding-rate must be within [0, 1]"
        );
        ensure!(
            (1..=64).contains(&self.conns),
            "sudoku outbound conns must be in 1..=64"
        );
        self.happy_eyeballs.validate()?;
        ClientHandshake::new(
            &self.server_key,
            &self.private_key,
            self.padding_rate,
            self.table_type.layout(),
        )?;
        if let Some(hm) = &self.httpmask
            && hm.enable
        {
            if let Some(host) = &hm.host {
                let h = host.trim();
                ensure!(
                    !h.is_empty()
                        && !h.contains('/')
                        && !h.chars().any(|c| c.is_whitespace() || c.is_control()),
                    "sudoku outbound httpmask.host must be host or host:port without scheme or path"
                );
            }
            if self.udp_mode == UdpMode::Force {
                ensure!(
                    hm.tls,
                    "sudoku outbound udp-mode 'force' with httpmask requires httpmask.tls: true (HTTP/3)"
                );
                let _ = build_h3_client_config(&self.tls, &self.effective_sni())?;
            } else if hm.tls {
                let _ = build_client_tls_config(&self.tls, &self.effective_sni())?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct User {
    #[serde(default)]
    pub name: Option<String>,
    pub credential: String,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("name", &self.name)
            .field("credential", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FallbackTarget {
    pub server: String,
    pub port: u16,
    pub tls: bool,
    pub host_header: Option<String>,
    pub path_prefix: String,
}

impl<'de> Deserialize<'de> for FallbackTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Addr(String),
            Obj { server: String, port: u16 },
        }
        match Raw::deserialize(deserializer)? {
            Raw::Obj { server, port } => Ok(Self {
                tls: port == 443,
                host_header: Some(if port == 80 || port == 443 {
                    server.clone()
                } else {
                    format!("{server}:{port}")
                }),
                server,
                port,
                path_prefix: String::new(),
            }),
            Raw::Addr(s) => parse_fallback_spec(&s).map_err(serde::de::Error::custom),
        }
    }
}

pub fn parse_fallback_spec(raw: &str) -> std::result::Result<FallbackTarget, String> {
    let s = raw.trim();
    if s.contains("://") {
        let u = Url::parse(s).map_err(|_| "invalid sudoku fallback URL".to_string())?;
        let tls = match u.scheme() {
            "http" => false,
            "https" => true,
            _ => return Err("sudoku fallback URL scheme must be http or https".into()),
        };
        let Some(host) = u.host_str() else {
            return Err("sudoku fallback URL missing host".into());
        };
        let server = host.trim_matches(['[', ']']).to_owned();
        if server.is_empty() {
            return Err("sudoku fallback URL empty host".into());
        }
        let port = u.port().unwrap_or(if tls { 443 } else { 80 });
        if port == 0 {
            return Err("sudoku fallback port must be non-zero".into());
        }
        let host_fmt = if server.contains(':') {
            format!("[{server}]")
        } else {
            server.clone()
        };
        let host_header = if (tls && port == 443) || (!tls && port == 80) {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let path_prefix = match u.path() {
            "" | "/" => String::new(),
            other => other.trim_end_matches('/').to_owned(),
        };
        return Ok(FallbackTarget {
            server,
            port,
            tls,
            host_header: Some(host_header),
            path_prefix,
        });
    }
    let (server, port) = split_host_port(s)?;
    if server.is_empty() || port == 0 {
        return Err("invalid sudoku fallback host:port".into());
    }
    let tls = port == 443;
    let host_fmt = if server.contains(':') {
        format!("[{server}]")
    } else {
        server.clone()
    };
    let host_header = if port == 80 || port == 443 {
        host_fmt
    } else {
        format!("{host_fmt}:{port}")
    };
    Ok(FallbackTarget {
        server,
        port,
        tls,
        host_header: Some(host_header),
        path_prefix: String::new(),
    })
}

fn split_host_port(s: &str) -> std::result::Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err(format!(
                "invalid fallback address '{s}': expected [host]:port"
            ));
        };
        let port = port_part
            .parse::<u16>()
            .map_err(|e| format!("invalid fallback port in '{s}': {e}"))?;
        return Ok((host.to_owned(), port));
    }
    let Some((host, port_part)) = s.rsplit_once(':') else {
        return Err(format!(
            "invalid fallback address '{s}': expected host:port"
        ));
    };
    if host.contains(':') {
        return Err(format!(
            "invalid IPv6 fallback address '{s}': wrap host in brackets [host]:port"
        ));
    }
    let port = port_part
        .parse::<u16>()
        .map_err(|e| format!("invalid fallback port in '{s}': {e}"))?;
    Ok((host.to_owned(), port))
}

pub fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once(']') {
            return h;
        }
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        return h;
    }
    trimmed
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    pub private_key: String,
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub padding_rate: f64,
    #[serde(default)]
    pub udp_mode: UdpMode,
    #[serde(default)]
    pub httpmask: Option<HttpMaskInbound>,
    #[serde(default)]
    pub fallback: Option<FallbackTarget>,
    #[serde(default = "default_true")]
    pub allow_udp: bool,
    #[serde(default, rename = "tfo")]
    pub tfo: Tfo,
    #[serde(
        default,
        rename = "tcp-congestion",
        deserialize_with = "deserialize_congestion"
    )]
    pub congestion: Option<Congestion>,
}

impl fmt::Debug for Inbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inbound")
            .field("private_key", &"<redacted>")
            .field("users_count", &self.users.len())
            .field("padding_rate", &self.padding_rate)
            .field("udp_mode", &self.udp_mode)
            .field("httpmask", &self.httpmask)
            .field("fallback", &self.fallback)
            .field("allow_udp", &self.allow_udp)
            .finish()
    }
}

impl Inbound {
    pub fn httpmask_enabled(&self) -> bool {
        self.httpmask.as_ref().is_some_and(|m| m.enable)
    }

    pub fn check(&self) -> Result<()> {
        ensure!(
            self.padding_rate.is_finite() && (0.0..=1.0).contains(&self.padding_rate),
            "sudoku inbound padding-rate must be within [0, 1]"
        );
        ensure!(
            !self.users.is_empty(),
            "sudoku inbound requires at least one user"
        );
        if self.udp_mode == UdpMode::Force {
            ensure!(
                !self.httpmask_enabled(),
                "sudoku inbound httpmask requires TCP listener (udp-mode cannot be 'force')"
            );
            ensure!(
                self.fallback.is_none(),
                "sudoku inbound fallback requires TCP listener (udp-mode cannot be 'force')"
            );
        }
        if let Some(fb) = &self.fallback {
            ensure!(
                !fb.server.trim().is_empty() && fb.port != 0,
                "sudoku inbound fallback requires non-empty server and non-zero port"
            );
        }
        let creds: Vec<(String, usize)> = self
            .users
            .iter()
            .enumerate()
            .map(|(idx, u)| (u.credential.clone(), idx))
            .collect();
        let _ = ServerHandshake::new(&self.private_key, &creds, self.padding_rate)?;
        let mut names = HashSet::new();
        for (i, u) in self.users.iter().enumerate() {
            if let Some(n) = u.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                ensure!(
                    names.insert(n),
                    "duplicate sudoku inbound user name at users[{i}]"
                );
            }
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn default_conns() -> usize {
    2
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

pub fn build_client_tls_config(
    tls: &ClientTls,
    sni: &str,
) -> Result<Arc<tokio_rustls::rustls::ClientConfig>> {
    use tokio_rustls::rustls as tr;
    use tr::DigitallySignedStruct;
    use tr::Error as TrError;
    use tr::SignatureScheme;
    use tr::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use tr::crypto::{
        CryptoProvider as TrProvider, aws_lc_rs as tr_aws, verify_tls12_signature,
        verify_tls13_signature,
    };
    use tr::pki_types::UnixTime as TrUnixTime;

    #[derive(Debug)]
    struct TrInsecureVerifier(Arc<TrProvider>);
    impl ServerCertVerifier for TrInsecureVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: TrUnixTime,
        ) -> std::result::Result<ServerCertVerified, TrError> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TrError> {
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
        ) -> std::result::Result<HandshakeSignatureValid, TrError> {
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
    struct TrPinnedVerifier {
        inner: Arc<dyn ServerCertVerifier>,
        pins: Vec<[u8; 32]>,
    }
    impl ServerCertVerifier for TrPinnedVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: TrUnixTime,
        ) -> std::result::Result<ServerCertVerified, TrError> {
            let hash = Sha256::digest(end_entity.as_ref());
            let matched = self
                .pins
                .iter()
                .any(|p| bool::from(p.as_slice().ct_eq(hash.as_slice())));
            if !matched {
                return Err(TrError::General(
                    "sudoku server certificate pin-sha256 mismatch".into(),
                ));
            }
            self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TrError> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TrError> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    let _ = ServerName::try_from(sni.to_owned()).context("invalid sudoku TLS server-name / SNI")?;
    let provider = Arc::new(tr_aws::default_provider());
    let inner: Arc<dyn ServerCertVerifier> = if tls.disable_cert_verify {
        Arc::new(TrInsecureVerifier(Arc::clone(&provider)))
    } else {
        let mut roots = tr::RootCertStore::empty();
        if let Some(path) = &tls.ca_file {
            let pem = fs::read(path)
                .with_context(|| format!("read sudoku ca-file '{}'", path.display()))?;
            for cert in parse_certs_pem(&pem)? {
                roots.add(cert).context("add sudoku ca-file cert")?;
            }
        }
        if let Some(lines) = &tls.ca {
            let pem = lines.join("\n");
            for cert in parse_certs_pem(pem.as_bytes())? {
                roots.add(cert).context("add sudoku inline ca cert")?;
            }
        }
        if roots.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        tr::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .context("build sudoku webpki server verifier")?
    };
    let verifier: Arc<dyn ServerCertVerifier> =
        if let Some(pins) = tls.pin_sha256.as_ref().filter(|p| !p.is_empty()) {
            Arc::new(TrPinnedVerifier {
                inner,
                pins: parse_pins(pins)?,
            })
        } else {
            inner
        };
    let client_auth = load_optional_client_auth(tls)?;

    let builder = tr::ClientConfig::builder_with_provider(provider);
    let builder = if let Some(raw_ech) = tls.ech_config.as_ref().filter(|s| !s.trim().is_empty()) {
        let cleaned: String = raw_ech
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .context("invalid sudoku ech-config base64")?;
        let ech_bytes = tr::pki_types::EchConfigListBytes::from(decoded);
        let ech = tr::client::EchConfig::new(ech_bytes, tr_aws::hpke::ALL_SUPPORTED_SUITES)
            .context("invalid sudoku ech-config")?;
        builder
            .with_ech(tr::client::EchMode::Enable(ech))
            .context("enable sudoku ech")?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .context("build rustls protocol versions")?
    };

    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match client_auth {
        Some((certs, key)) => builder
            .with_client_auth_cert(certs, key)
            .context("set sudoku client cert")?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = match &tls.alpn {
        Some(list) if !list.is_empty() => list.iter().map(|s| s.as_bytes().to_vec()).collect(),
        _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    };
    if tls.disable_sni {
        cfg.enable_sni = false;
    }
    Ok(Arc::new(cfg))
}

pub fn build_h3_client_config(tls: &ClientTls, sni: &str) -> Result<quinn::ClientConfig> {
    let _ = ServerName::try_from(sni.to_owned()).context("invalid sudoku H3 server-name / SNI")?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = build_verifier(tls, &provider)?;
    let client_auth = load_optional_client_auth(tls)?;

    let has_ech = tls
        .ech_config
        .as_ref()
        .is_some_and(|s| !s.trim().is_empty());
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = if let Some(raw_ech) = tls.ech_config.as_ref().filter(|s| !s.trim().is_empty()) {
        let cleaned: String = raw_ech
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .context("invalid sudoku ech-config base64")?;
        let ech_bytes = rustls::pki_types::EchConfigListBytes::from(decoded);
        let ech = rustls::client::EchConfig::new(ech_bytes, aws_lc_rs::hpke::ALL_SUPPORTED_SUITES)
            .context("invalid sudoku ech-config")?;
        builder.with_ech(rustls::client::EchMode::Enable(ech))?
    } else {
        builder.with_protocol_versions(&[&TLS13])?
    };

    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match client_auth {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key)?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    if tls.disable_sni {
        cfg.enable_sni = false;
    }
    let chrome = !has_ech && !tls.disable_sni;
    if chrome {
        cfg.resumption = rustls::client::Resumption::disabled();
        cfg.cert_decompressors
            .retain(|d| d.algorithm() == CertificateCompressionAlgorithm::Brotli);
        cfg.client_hello_customizer = Some(Arc::new(ChromeQuicHello));
    }

    let mut quic_client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(cfg)?));
    if chrome {
        quic_client.initial_dst_cid_provider(Arc::new(|| {
            use quinn::ConnectionIdGenerator;
            quinn_proto::RandomConnectionIdGenerator::new(
                calibox_chrome_quic::INITIAL_CONNECTION_ID_LEN,
            )
            .generate_cid()
        }));
    }
    let mut transport = quinn::TransportConfig::default();
    if chrome {
        calibox_chrome_quic::configure(&mut transport)?;
    } else {
        transport.max_idle_timeout(Some(calibox_chrome_quic::MAX_IDLE_TIMEOUT.try_into()?));
    }
    quic_client.transport_config(Arc::new(transport));
    Ok(quic_client)
}

fn build_verifier(
    tls: &ClientTls,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>> {
    let inner: Arc<dyn ServerCertVerifier> = if tls.disable_cert_verify {
        Arc::new(InsecureCertVerifier(Arc::clone(provider)))
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(path) = &tls.ca_file {
            let pem = fs::read(path)
                .with_context(|| format!("read sudoku ca-file '{}'", path.display()))?;
            for cert in parse_certs_pem(&pem)? {
                roots.add(cert).context("add sudoku ca-file cert")?;
            }
        }
        if let Some(lines) = &tls.ca {
            let pem = lines.join("\n");
            for cert in parse_certs_pem(pem.as_bytes())? {
                roots.add(cert).context("add sudoku inline ca cert")?;
            }
        }
        if roots.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
            .build()
            .context("build sudoku webpki server verifier")?
    };

    if let Some(pins) = tls.pin_sha256.as_ref().filter(|p| !p.is_empty()) {
        Ok(Arc::new(PinnedCertVerifier {
            inner,
            pins: parse_pins(pins)?,
        }))
    } else {
        Ok(inner)
    }
}

fn load_optional_client_auth(
    tls: &ClientTls,
) -> Result<Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>> {
    let cert_pem = if let Some(lines) = &tls.client_cert {
        Some(lines.join("\n").into_bytes())
    } else if let Some(path) = &tls.client_cert_file {
        Some(
            fs::read(path)
                .with_context(|| format!("read sudoku client-cert-file '{}'", path.display()))?,
        )
    } else {
        None
    };

    let key_pem = if let Some(lines) = &tls.client_key {
        Some(lines.join("\n").into_bytes())
    } else if let Some(path) = &tls.client_key_file {
        Some(
            fs::read(path)
                .with_context(|| format!("read sudoku client-key-file '{}'", path.display()))?,
        )
    } else {
        None
    };

    match (cert_pem, key_pem) {
        (Some(c), Some(k)) => Ok(Some((parse_certs_pem(&c)?, parse_key_pem(&k)?))),
        (None, None) => Ok(None),
        _ => bail!("sudoku client cert and key must both be provided"),
    }
}

fn parse_certs_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<_, _>>()
        .context("parse PEM certificates")?;
    ensure!(!certs.is_empty(), "no PEM certificates found");
    Ok(certs)
}

fn parse_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem).context("parse PEM private key")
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
        ensure!(
            hex.len() == 64,
            "invalid pin-sha256 length: expected 64 hex chars, got {}",
            hex.len()
        );
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|e| anyhow::anyhow!("invalid pin-sha256 hex: {e}"))?;
        }
        out.push(bytes);
    }
    Ok(out)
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
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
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
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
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
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let hash = Sha256::digest(end_entity.as_ref());
        let matched = self
            .pins
            .iter()
            .any(|p| bool::from(p.as_slice().ct_eq(hash.as_slice())));
        if !matched {
            return Err(RustlsError::General(
                "sudoku server certificate pin-sha256 mismatch".into(),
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
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct ChromeQuicHello;

impl ClientHelloCustomizer for ChromeQuicHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> std::result::Result<Option<ClientHelloPlan>, RustlsError> {
        if !context.is_quic {
            return Err(RustlsError::General(
                "ChromeQuicHello requires QUIC ClientHello".into(),
            ));
        }
        const DISABLED: [u16; 5] = [0x0005, 0x000b, 0x0017, 0x0023, 0xff01];
        let mut order = calibox_chrome_quic::EXTENSIONS;
        order.shuffle(&mut OsRng);
        let mut signatures = vec![
            0,
            (calibox_chrome_quic::SIGNATURE_ALGORITHMS.len() * 2) as u8,
        ];
        for alg in calibox_chrome_quic::SIGNATURE_ALGORITHMS {
            signatures.extend_from_slice(&alg.to_be_bytes());
        }
        let groups: Vec<_> = calibox_chrome_quic::SUPPORTED_GROUPS
            .map(NamedGroup::from)
            .into();
        let exact = vec![
            ClientHelloExactExtension::new(
                calibox_chrome_quic::EXT_SIGNATURE_ALGORITHMS,
                signatures,
            )?,
            ClientHelloExactExtension::new(
                calibox_chrome_quic::EXT_ENCRYPTED_CLIENT_HELLO,
                calibox_chrome_quic::grease_ech(),
            )?,
        ];
        let settings = ClientHelloRawExtension::new(
            calibox_chrome_quic::EXT_APPLICATION_SETTINGS,
            calibox_chrome_quic::H3_PROTOCOLS.to_vec(),
        )?;
        let plan = ClientHelloPlan::new()
            .with_cipher_suites(ClientHelloCipherSuites::try_from(
                calibox_chrome_quic::CIPHER_SUITES
                    .map(CipherSuite::from)
                    .to_vec(),
            )?)
            .with_supported_versions(ClientHelloSupportedVersions::try_from(vec![
                rustls::ProtocolVersion::TLSv1_3,
            ])?)
            .with_advertised_supported_versions(ClientHelloAdvertisedSupportedVersions::try_from(
                vec![rustls::ProtocolVersion::TLSv1_3],
            )?)
            .with_supported_groups(ClientHelloSupportedGroups::try_from(groups.clone())?)
            .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(
                groups,
            )?)
            .with_key_share_plan(ClientHelloKeySharePlan::try_from(
                calibox_chrome_quic::KEY_SHARES
                    .map(NamedGroup::from)
                    .to_vec(),
            )?)
            .with_certificate_compression_algorithms(
                ClientHelloCertificateCompressionAlgorithms::try_from(vec![
                    CertificateCompressionAlgorithm::from(
                        calibox_chrome_quic::CERTIFICATE_COMPRESSION,
                    ),
                ])?,
            )
            .with_extensions(ClientHelloExtensionPlan::try_from(DISABLED.to_vec())?)
            .with_extension_order(ClientHelloExtensionOrder::try_from(order.to_vec())?)
            .with_raw_extensions(ClientHelloRawExtensions::try_from(vec![settings])?)
            .with_exact_extensions(ClientHelloExactExtensions::try_from(exact)?);
        Ok(Some(plan))
    }
}
