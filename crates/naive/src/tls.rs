//! TCP TLS (`tokio-rustls`) and Chrome-shaped QUIC TLS (`shaped-rustls` + `xray-quinn`
//! + `calibox-chrome-quic`) builders and `dialer-proxy` UDP socket adapter for `calibox-naive`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use calibox_transport::tls::ServerTls;
use calibox_transport::udp::Association;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::{rngs::OsRng, seq::SliceRandom};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::rustls as tcp_rustls;
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, prelude::FromDer};

use crate::config::{ClientTls, QuicCongestion};

// ============================================================================
// Shared PEM & Pin Helpers
// ============================================================================

fn parse_pins(pins: &[String]) -> Result<Vec<[u8; 32]>> {
    let mut out = Vec::with_capacity(pins.len());
    for pin in pins {
        let trimmed = pin
            .trim()
            .strip_prefix("sha256/")
            .or_else(|| pin.trim().strip_prefix("sha256:"))
            .unwrap_or(pin.trim());
        let hex: String = trimmed
            .chars()
            .filter(|c| *c != ':' && !c.is_ascii_whitespace())
            .collect();
        ensure!(
            hex.len() == 64,
            "invalid naive pin-sha256 length: expected 64 hex chars, got {}",
            hex.len()
        );
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|e| anyhow::anyhow!("invalid naive pin-sha256 hex: {e}"))?;
        }
        out.push(bytes);
    }
    Ok(out)
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum SniPattern {
    Exact(String),
    Wildcard(String),
}

fn parse_sni_pattern(raw: &str) -> Result<SniPattern> {
    ensure!(
        !raw.is_empty() && !raw.chars().any(|c| c.is_whitespace() || c.is_control()),
        "invalid naive TLS server name"
    );
    let normalized = raw.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = normalized.strip_prefix("*.") {
        ensure!(
            !suffix.is_empty()
                && !suffix.contains('*')
                && !suffix.starts_with('.')
                && !suffix.ends_with('.')
                && !suffix.contains(".."),
            "invalid naive TLS wildcard server name"
        );
        Ok(SniPattern::Wildcard(suffix.to_owned()))
    } else {
        ensure!(
            !normalized.is_empty()
                && !normalized.contains('*')
                && !normalized.starts_with('.')
                && !normalized.ends_with('.')
                && !normalized.contains(".."),
            "invalid naive TLS server name"
        );
        Ok(SniPattern::Exact(normalized))
    }
}

fn extract_cert_sni_patterns(leaf_der: &[u8]) -> Result<Vec<SniPattern>> {
    let (_, cert) =
        X509Certificate::from_der(leaf_der).context("invalid naive leaf X.509 certificate")?;
    let mut patterns = Vec::new();
    let mut seen = HashSet::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .context("invalid naive certificate SAN extension")?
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

// ============================================================================
// TCP TLS (`tokio_rustls::rustls`) Client & Server
// ============================================================================

mod tcp_impl {
    use super::*;
    use tcp_rustls::client::WebPkiServerVerifier;
    use tcp_rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use tcp_rustls::crypto::{
        CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
    };
    use tcp_rustls::pki_types::pem::PemObject;
    use tcp_rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use tcp_rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
    use tcp_rustls::sign::CertifiedKey;
    use tcp_rustls::{
        ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme,
    };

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

    fn load_cert_source(
        file: Option<&Path>,
        inline: Option<&[String]>,
    ) -> Result<Vec<CertificateDer<'static>>> {
        match (file, inline) {
            (Some(path), None) => {
                let pem = fs::read(path)
                    .with_context(|| format!("read naive cert '{}'", path.display()))?;
                parse_certs_pem(&pem)
            }
            (None, Some(lines)) => parse_certs_pem(lines.join("\n").as_bytes()),
            (Some(_), Some(_)) => bail!("naive cert-file and cert are mutually exclusive"),
            (None, None) => bail!("naive certificate missing cert / cert-file"),
        }
    }

    fn load_key_source(
        file: Option<&Path>,
        inline: Option<&[String]>,
    ) -> Result<PrivateKeyDer<'static>> {
        match (file, inline) {
            (Some(path), None) => {
                let pem = fs::read(path)
                    .with_context(|| format!("read naive key '{}'", path.display()))?;
                parse_key_pem(&pem)
            }
            (None, Some(lines)) => parse_key_pem(lines.join("\n").as_bytes()),
            (Some(_), Some(_)) => bail!("naive key-file and key are mutually exclusive"),
            (None, None) => bail!("naive certificate missing key / key-file"),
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
                    .with_context(|| format!("read naive client-cert-file '{}'", path.display()))?,
            )
        } else {
            None
        };
        let key_pem = if let Some(lines) = &tls.client_key {
            Some(lines.join("\n").into_bytes())
        } else if let Some(path) = &tls.client_key_file {
            Some(
                fs::read(path)
                    .with_context(|| format!("read naive client-key-file '{}'", path.display()))?,
            )
        } else {
            None
        };
        match (cert_pem, key_pem) {
            (Some(c), Some(k)) => Ok(Some((parse_certs_pem(&c)?, parse_key_pem(&k)?))),
            (None, None) => Ok(None),
            _ => bail!("naive client cert and key must both be provided"),
        }
    }

    #[derive(Debug)]
    struct InsecureVerifier(Arc<CryptoProvider>);

    impl ServerCertVerifier for InsecureVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, tcp_rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, tcp_rustls::Error> {
            verify_tls12_signature(msg, cert, dss, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, tcp_rustls::Error> {
            verify_tls13_signature(msg, cert, dss, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[derive(Debug)]
    struct PinnedVerifier {
        inner: Arc<dyn ServerCertVerifier>,
        pins: Vec<[u8; 32]>,
    }

    impl ServerCertVerifier for PinnedVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp: &[u8],
            now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, tcp_rustls::Error> {
            let hash = Sha256::digest(end_entity.as_ref());
            let matched = self
                .pins
                .iter()
                .any(|p| bool::from(p.as_slice().ct_eq(hash.as_slice())));
            if !matched {
                return Err(tcp_rustls::Error::General(
                    "naive server certificate pin-sha256 mismatch".into(),
                ));
            }
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
        }
        fn verify_tls12_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, tcp_rustls::Error> {
            self.inner.verify_tls12_signature(msg, cert, dss)
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, tcp_rustls::Error> {
            self.inner.verify_tls13_signature(msg, cert, dss)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    pub fn build_client(tls: &ClientTls) -> Result<Arc<ClientConfig>> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let client_auth = load_optional_client_auth(tls)?;

        let inner_verifier: Arc<dyn ServerCertVerifier> = if tls.disable_cert_verify {
            Arc::new(InsecureVerifier(Arc::clone(&provider)))
        } else {
            let mut roots = RootCertStore::empty();
            if let Some(path) = &tls.ca_file {
                let pem = fs::read(path)
                    .with_context(|| format!("read naive ca-file '{}'", path.display()))?;
                for cert in parse_certs_pem(&pem)? {
                    roots.add(cert).context("add naive ca-file cert")?;
                }
            }
            if let Some(lines) = &tls.ca {
                let pem = lines.join("\n");
                for cert in parse_certs_pem(pem.as_bytes())? {
                    roots.add(cert).context("add naive inline ca cert")?;
                }
            }
            if roots.is_empty() {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .context("build naive webpki server verifier")?
        };

        let verifier: Arc<dyn ServerCertVerifier> =
            if let Some(pins) = tls.pin_sha256.as_ref().filter(|p| !p.is_empty()) {
                Arc::new(PinnedVerifier {
                    inner: inner_verifier,
                    pins: parse_pins(pins)?,
                })
            } else {
                inner_verifier
            };

        let builder = ClientConfig::builder_with_provider(provider);
        let builder =
            if let Some(raw_ech) = tls.ech_config.as_ref().filter(|s| !s.trim().is_empty()) {
                let cleaned: String = raw_ech
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(cleaned)
                    .context("invalid naive ech-config base64")?;
                let ech_bytes = tcp_rustls::pki_types::EchConfigListBytes::from(decoded);
                let ech = tcp_rustls::client::EchConfig::new(
                    ech_bytes,
                    aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
                )
                .context("invalid naive ech-config")?;
                builder
                    .with_ech(tcp_rustls::client::EchMode::Enable(ech))
                    .context("enable naive ech")?
            } else {
                builder
                    .with_safe_default_protocol_versions()
                    .context("build naive rustls client versions")?
            };

        let builder = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        let mut cfg = match client_auth {
            Some((certs, key)) => builder
                .with_client_auth_cert(certs, key)
                .context("set naive client auth cert")?,
            None => builder.with_no_client_auth(),
        };

        cfg.alpn_protocols = match &tls.alpn {
            Some(list) if !list.is_empty() => list.iter().map(|s| s.as_bytes().to_vec()).collect(),
            _ => vec![b"h2".to_vec()],
        };
        if tls.disable_sni {
            cfg.enable_sni = false;
        }
        Ok(Arc::new(cfg))
    }

    #[derive(Debug)]
    struct SniResolver {
        default: Arc<CertifiedKey>,
        exact: HashMap<String, Arc<CertifiedKey>>,
        wildcards: HashMap<String, Arc<CertifiedKey>>,
    }

    impl ResolvesServerCert for SniResolver {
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

    pub fn build_server(tls: &ServerTls) -> Result<Arc<ServerConfig>> {
        ensure!(
            !tls.certs.is_empty(),
            "naive server tls requires at least one certificate"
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
                    .context("invalid naive server certificate or private key")?,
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

        let resolver = Arc::new(SniResolver {
            default: default.expect("non-empty certs"),
            exact,
            wildcards,
        });
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?;

        let mut cfg = if tls.client_ca_file.is_some() || tls.client_ca.is_some() {
            let mut roots = RootCertStore::empty();
            if let Some(ca_file) = &tls.client_ca_file {
                let pem = fs::read(ca_file).with_context(|| {
                    format!("read naive client-ca-file '{}'", ca_file.display())
                })?;
                for cert in parse_certs_pem(&pem)? {
                    roots.add(cert).context("add client-ca-file cert")?;
                }
            }
            if let Some(ca_lines) = &tls.client_ca {
                let pem = ca_lines.join("\n");
                for cert in parse_certs_pem(pem.as_bytes())? {
                    roots.add(cert).context("add inline client-ca cert")?;
                }
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .context("build naive client cert verifier")?;
            builder
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(resolver)
        } else {
            builder.with_no_client_auth().with_cert_resolver(resolver)
        };

        cfg.alpn_protocols = match &tls.alpn {
            Some(list) if !list.is_empty() => list.iter().map(|s| s.as_bytes().to_vec()).collect(),
            _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        Ok(Arc::new(cfg))
    }
}

pub use tcp_impl::{
    build_client as build_tcp_client_config, build_server as build_tcp_server_config,
};

// ============================================================================
// QUIC TLS (`shaped-rustls` + `xray-quinn` + `calibox-chrome-quic`)
// ============================================================================

mod quic_impl {
    use super::*;
    use calibox_chrome_quic::*;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::{
        ClientHelloAdvertisedSupportedGroups, ClientHelloAdvertisedSupportedVersions,
        ClientHelloCertificateCompressionAlgorithms, ClientHelloCipherSuites, ClientHelloContext,
        ClientHelloCustomizer, ClientHelloExactExtension, ClientHelloExactExtensions,
        ClientHelloExtensionOrder, ClientHelloExtensionPlan, ClientHelloKeySharePlan,
        ClientHelloPlan, ClientHelloRawExtension, ClientHelloRawExtensions,
        ClientHelloSupportedGroups, ClientHelloSupportedVersions,
    };
    use rustls::crypto::{
        CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
    use rustls::sign::CertifiedKey;
    use rustls::{
        CertificateCompressionAlgorithm, CipherSuite, ClientConfig, DigitallySignedStruct,
        Error as RustlsError, NamedGroup, RootCertStore, ServerConfig, SignatureScheme,
    };

    const DISABLED_QUIC_EXTENSIONS: [u16; 5] = [0x0005, 0x000b, 0x0017, 0x0023, 0xff01];

    #[derive(Debug)]
    struct ChromeQuicCustomizer;

    impl ClientHelloCustomizer for ChromeQuicCustomizer {
        fn build_client_hello_plan(
            &self,
            context: ClientHelloContext<'_>,
        ) -> std::result::Result<Option<ClientHelloPlan>, RustlsError> {
            if !context.is_quic {
                return Ok(None);
            }
            let mut order = EXTENSIONS;
            order.shuffle(&mut OsRng);
            let mut signatures = vec![0, (SIGNATURE_ALGORITHMS.len() * 2) as u8];
            for alg in SIGNATURE_ALGORITHMS {
                signatures.extend_from_slice(&alg.to_be_bytes());
            }
            let groups: Vec<_> = SUPPORTED_GROUPS.map(NamedGroup::from).into();
            let exact = vec![
                ClientHelloExactExtension::new(EXT_SIGNATURE_ALGORITHMS, signatures)?,
                ClientHelloExactExtension::new(EXT_ENCRYPTED_CLIENT_HELLO, grease_ech())?,
            ];
            let alps =
                ClientHelloRawExtension::new(EXT_APPLICATION_SETTINGS, H3_PROTOCOLS.to_vec())?;
            let anchors =
                ClientHelloRawExtension::new(EXT_TRUST_ANCHORS, TRUST_ANCHORS_BODY.to_vec())?;
            let plan = ClientHelloPlan::new()
                .with_cipher_suites(ClientHelloCipherSuites::try_from(
                    CIPHER_SUITES.map(CipherSuite::from).to_vec(),
                )?)
                .with_supported_versions(ClientHelloSupportedVersions::try_from(vec![
                    rustls::ProtocolVersion::TLSv1_3,
                ])?)
                .with_advertised_supported_versions(
                    ClientHelloAdvertisedSupportedVersions::try_from(vec![
                        rustls::ProtocolVersion::TLSv1_3,
                    ])?,
                )
                .with_supported_groups(ClientHelloSupportedGroups::try_from(groups.clone())?)
                .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(
                    groups,
                )?)
                .with_key_share_plan(ClientHelloKeySharePlan::try_from(
                    KEY_SHARES.map(NamedGroup::from).to_vec(),
                )?)
                .with_certificate_compression_algorithms(
                    ClientHelloCertificateCompressionAlgorithms::try_from(vec![
                        CertificateCompressionAlgorithm::from(CERTIFICATE_COMPRESSION),
                    ])?,
                )
                .with_extensions(ClientHelloExtensionPlan::try_from(
                    DISABLED_QUIC_EXTENSIONS.to_vec(),
                )?)
                .with_extension_order(ClientHelloExtensionOrder::try_from(order.to_vec())?)
                .with_raw_extensions(ClientHelloRawExtensions::try_from(vec![alps, anchors])?)
                .with_exact_extensions(ClientHelloExactExtensions::try_from(exact)?);
            Ok(Some(plan))
        }
    }

    pub struct EmptyCidGenerator;

    impl quinn::ConnectionIdGenerator for EmptyCidGenerator {
        fn generate_cid(&mut self) -> quinn::ConnectionId {
            quinn::ConnectionId::new(&[])
        }
        fn cid_len(&self) -> usize {
            0
        }
        fn cid_lifetime(&self) -> Option<Duration> {
            None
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

    fn load_cert_source(
        file: Option<&Path>,
        inline: Option<&[String]>,
    ) -> Result<Vec<CertificateDer<'static>>> {
        match (file, inline) {
            (Some(path), None) => parse_certs_pem(&fs::read(path)?),
            (None, Some(lines)) => parse_certs_pem(lines.join("\n").as_bytes()),
            (Some(_), Some(_)) => bail!("naive cert-file and cert are mutually exclusive"),
            (None, None) => bail!("naive certificate missing cert / cert-file"),
        }
    }

    fn load_key_source(
        file: Option<&Path>,
        inline: Option<&[String]>,
    ) -> Result<PrivateKeyDer<'static>> {
        match (file, inline) {
            (Some(path), None) => parse_key_pem(&fs::read(path)?),
            (None, Some(lines)) => parse_key_pem(lines.join("\n").as_bytes()),
            (Some(_), Some(_)) => bail!("naive key-file and key are mutually exclusive"),
            (None, None) => bail!("naive certificate missing key / key-file"),
        }
    }

    fn load_optional_client_auth(
        tls: &ClientTls,
    ) -> Result<Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>> {
        let cert_pem = if let Some(lines) = &tls.client_cert {
            Some(lines.join("\n").into_bytes())
        } else if let Some(path) = &tls.client_cert_file {
            Some(fs::read(path)?)
        } else {
            None
        };
        let key_pem = if let Some(lines) = &tls.client_key {
            Some(lines.join("\n").into_bytes())
        } else if let Some(path) = &tls.client_key_file {
            Some(fs::read(path)?)
        } else {
            None
        };
        match (cert_pem, key_pem) {
            (Some(c), Some(k)) => Ok(Some((parse_certs_pem(&c)?, parse_key_pem(&k)?))),
            (None, None) => Ok(None),
            _ => bail!("naive client cert and key must both be provided"),
        }
    }

    #[derive(Debug)]
    struct InsecureVerifier(Arc<CryptoProvider>);

    impl ServerCertVerifier for InsecureVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, RustlsError> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
            verify_tls12_signature(msg, cert, dss, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
            verify_tls13_signature(msg, cert, dss, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[derive(Debug)]
    struct PinnedVerifier {
        inner: Arc<dyn ServerCertVerifier>,
        pins: Vec<[u8; 32]>,
    }

    impl ServerCertVerifier for PinnedVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp: &[u8],
            now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, RustlsError> {
            let hash = Sha256::digest(end_entity.as_ref());
            let matched = self
                .pins
                .iter()
                .any(|p| bool::from(p.as_slice().ct_eq(hash.as_slice())));
            if !matched {
                return Err(RustlsError::General(
                    "naive QUIC server certificate pin-sha256 mismatch".into(),
                ));
            }
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
        }
        fn verify_tls12_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
            self.inner.verify_tls12_signature(msg, cert, dss)
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
            self.inner.verify_tls13_signature(msg, cert, dss)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    fn apply_congestion(transport: &mut quinn_proto::TransportConfig, cc: QuicCongestion) {
        match cc {
            QuicCongestion::Cubic => {
                transport.congestion_controller_factory(Arc::new(
                    quinn_proto::congestion::CubicConfig::default(),
                ));
            }
            QuicCongestion::Bbr => {
                transport.congestion_controller_factory(Arc::new(
                    quinn_proto::congestion::BbrConfig::default(),
                ));
            }
            QuicCongestion::NewReno => {
                transport.congestion_controller_factory(Arc::new(
                    quinn_proto::congestion::NewRenoConfig::default(),
                ));
            }
        }
    }

    pub fn build_quic_client(
        tls: &ClientTls,
        cc: QuicCongestion,
        stream_window: u32,
        conn_window: u32,
    ) -> Result<quinn::ClientConfig> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let client_auth = load_optional_client_auth(tls)?;

        let inner_verifier: Arc<dyn ServerCertVerifier> = if tls.disable_cert_verify {
            Arc::new(InsecureVerifier(Arc::clone(&provider)))
        } else {
            let mut roots = RootCertStore::empty();
            if let Some(path) = &tls.ca_file {
                for cert in parse_certs_pem(&fs::read(path)?)? {
                    roots.add(cert)?;
                }
            }
            if let Some(lines) = &tls.ca {
                for cert in parse_certs_pem(lines.join("\n").as_bytes())? {
                    roots.add(cert)?;
                }
            }
            if roots.is_empty() {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()?
        };

        let verifier: Arc<dyn ServerCertVerifier> =
            if let Some(pins) = tls.pin_sha256.as_ref().filter(|p| !p.is_empty()) {
                Arc::new(PinnedVerifier {
                    inner: inner_verifier,
                    pins: parse_pins(pins)?,
                })
            } else {
                inner_verifier
            };

        let has_real_ech = tls
            .ech_config
            .as_ref()
            .is_some_and(|s| !s.trim().is_empty());
        let builder = ClientConfig::builder_with_provider(provider);
        let builder = if let Some(raw_ech) =
            tls.ech_config.as_ref().filter(|s| !s.trim().is_empty())
        {
            let cleaned: String = raw_ech
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let decoded = base64::engine::general_purpose::STANDARD.decode(cleaned)?;
            let ech_bytes = rustls::pki_types::EchConfigListBytes::from(decoded);
            let ech =
                rustls::client::EchConfig::new(ech_bytes, aws_lc_rs::hpke::ALL_SUPPORTED_SUITES)?;
            builder.with_ech(rustls::client::EchMode::Enable(ech))?
        } else {
            builder.with_protocol_versions(&[&rustls::version::TLS13])?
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
        // Enable Chrome 159 QUIC ClientHello shaping whenever real ECH / disable-sni isn't overriding it.
        if !has_real_ech && !tls.disable_sni {
            cfg.client_hello_customizer = Some(Arc::new(ChromeQuicCustomizer));
        }

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
            .context("build naive QUIC client crypto")?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        let mut transport = quinn_proto::TransportConfig::default();
        if !has_real_ech && !tls.disable_sni {
            calibox_chrome_quic::configure(&mut transport)?;
        }
        transport
            .stream_receive_window(stream_window.into())
            .receive_window(conn_window.into())
            .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
            .keep_alive_interval(Some(Duration::from_secs(15)));
        apply_congestion(&mut transport, cc);
        client_cfg.transport_config(Arc::new(transport));
        Ok(client_cfg)
    }

    #[derive(Debug)]
    struct SniResolver {
        default: Arc<CertifiedKey>,
        exact: HashMap<String, Arc<CertifiedKey>>,
        wildcards: HashMap<String, Arc<CertifiedKey>>,
    }

    impl ResolvesServerCert for SniResolver {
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

    pub fn build_quic_server(
        tls: &ServerTls,
        cc: QuicCongestion,
        stream_window: u32,
        conn_window: u32,
    ) -> Result<quinn::ServerConfig> {
        ensure!(
            !tls.certs.is_empty(),
            "naive QUIC server tls requires at least one certificate"
        );
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut default = None;
        let mut exact = HashMap::new();
        let mut wildcards = HashMap::new();

        for pair in &tls.certs {
            let certs = load_cert_source(pair.cert_file.as_deref(), pair.cert.as_deref())?;
            let key = load_key_source(pair.key_file.as_deref(), pair.key.as_deref())?;
            let certified = Arc::new(CertifiedKey::from_der(certs, key, &provider)?);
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

        let resolver = Arc::new(SniResolver {
            default: default.expect("non-empty certs"),
            exact,
            wildcards,
        });
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?;
        let mut cfg = if tls.client_ca_file.is_some() || tls.client_ca.is_some() {
            let mut roots = RootCertStore::empty();
            if let Some(ca_file) = &tls.client_ca_file {
                for cert in parse_certs_pem(&fs::read(ca_file)?)? {
                    roots.add(cert)?;
                }
            }
            if let Some(ca_lines) = &tls.client_ca {
                for cert in parse_certs_pem(ca_lines.join("\n").as_bytes())? {
                    roots.add(cert)?;
                }
            }
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
            builder
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(resolver)
        } else {
            builder.with_no_client_auth().with_cert_resolver(resolver)
        };
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        cfg.max_early_data_size = u32::MAX;

        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(cfg)
            .context("build naive QUIC server crypto")?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut transport = quinn_proto::TransportConfig::default();
        transport
            .stream_receive_window(stream_window.into())
            .receive_window(conn_window.into())
            .max_concurrent_bidi_streams(1024u32.into())
            .max_concurrent_uni_streams(32u32.into())
            .max_idle_timeout(Some(Duration::from_secs(60).try_into()?));
        apply_congestion(&mut transport, cc);
        server_cfg.transport_config(Arc::new(transport));
        Ok(server_cfg)
    }
}

pub use quic_impl::{
    EmptyCidGenerator, build_quic_client as build_quic_client_config,
    build_quic_server as build_quic_server_config,
};

// ============================================================================
// `TunnelUdpSocket`: adapts `calibox_transport::udp::Association` to `quinn::AsyncUdpSocket`
// so `naive` with `quic: true` supports `dialer-proxy` chaining.
// ============================================================================

const UDP_CHANNEL_CAPACITY: usize = 512;
const MAX_UDP_RECV_BATCH: usize = 32;

#[derive(Debug)]
pub struct TunnelUdpSocket {
    remote: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    worker: JoinHandle<()>,
}

impl TunnelUdpSocket {
    pub fn new(mut association: Association, remote: SocketAddr) -> Self {
        let (tx, mut outgoing) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        let (incoming, rx) = mpsc::channel(UDP_CHANNEL_CAPACITY);
        let worker = if let Some((mut tx_half, mut rx_half)) = association.try_split() {
            tokio::spawn(async move {
                let send_loop = async move {
                    while let Some(pkt) = outgoing.recv().await {
                        if tx_half.send(pkt).await.is_err() {
                            break;
                        }
                    }
                };
                let recv_loop = async move {
                    while let Ok(pkt) = rx_half.recv().await {
                        if matches!(
                            incoming.try_send(pkt),
                            Err(mpsc::error::TrySendError::Closed(_))
                        ) {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = send_loop => {}
                    _ = recv_loop => {}
                }
            })
        } else {
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        pkt = outgoing.recv() => {
                            let Some(pkt) = pkt else { break };
                            if association.send(pkt).await.is_err() {
                                break;
                            }
                        }
                        pkt = association.recv() => {
                            let Ok(pkt) = pkt else { break };
                            if matches!(
                                incoming.try_send(pkt),
                                Err(mpsc::error::TrySendError::Closed(_))
                            ) {
                                break;
                            }
                        }
                    }
                }
            })
        };
        Self {
            remote,
            tx,
            rx: Mutex::new(rx),
            worker,
        }
    }
}

impl Drop for TunnelUdpSocket {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

fn closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "naive dialer UDP tunnel closed")
}

struct TunnelPoller {
    tx: mpsc::Sender<Vec<u8>>,
    wait: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for TunnelPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NaiveTunnelPoller")
    }
}

impl UdpPoller for TunnelPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let wait = this.wait.get_or_insert_with(|| {
            let tx = this.tx.clone();
            Box::pin(async move { tx.reserve_owned().await.map(drop).map_err(|_| closed_err()) })
        });
        let res = ready!(wait.as_mut().poll(cx));
        this.wait = None;
        Poll::Ready(res)
    }
}

impl AsyncUdpSocket for TunnelUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TunnelPoller {
            tx: self.tx.clone(),
            wait: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.remote {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.tx
            .try_send(transmit.contents.to_vec())
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => closed_err(),
            })
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let limit = bufs.len().min(meta.len());
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut rx = self.rx.lock().unwrap();
        let mut count = 0;
        loop {
            let pkt = if count == 0 {
                ready!(rx.poll_recv(cx)).ok_or_else(closed_err)?
            } else {
                match rx.try_recv() {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };
            let len = pkt.len();
            if len == 0 || len > bufs[count].len() {
                continue;
            }
            bufs[count][..len].copy_from_slice(&pkt);
            meta[count] = RecvMeta {
                addr: self.remote,
                len,
                stride: len,
                ..Default::default()
            };
            count += 1;
            if count == limit {
                break;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn max_receive_batch(&self) -> usize {
        MAX_UDP_RECV_BATCH
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(if self.remote.is_ipv4() {
            ([0; 4], 0).into()
        } else {
            ([0; 16], 0).into()
        })
    }
}
