//! Chrome-shaped TCP TLS (`shaped-rustls`), TCP server TLS (`tokio-rustls`), and
//! Chrome-shaped QUIC TLS (`shaped-rustls` + `xray-quinn` + `calibox-chrome-quic`)
//! builders and `dialer-proxy` UDP socket adapter for `calibox-naive`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::future::{Future, poll_fn};
use std::io::{self, BufRead as _, IoSlice, IoSliceMut, Write as _};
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
use rand::{RngCore as _, rngs::OsRng, seq::SliceRandom};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::rustls as tcp_rustls;
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, prelude::FromDer};

use crate::config::{ClientTls, QuicCongestion};

// ============================================================================
// Shared PEM, Certificate SNI & Pin Helpers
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
// TCP Server TLS (`tokio_rustls::rustls`) for `inbound.rs`
// ============================================================================

mod tcp_server_impl {
    use super::*;
    use tcp_rustls::crypto::aws_lc_rs;
    use tcp_rustls::pki_types::pem::PemObject;
    use tcp_rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tcp_rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
    use tcp_rustls::sign::CertifiedKey;
    use tcp_rustls::{RootCertStore, ServerConfig};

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

    pub fn build_server(
        tls: &ServerTls,
        fallback_for_alpn: Option<
            &std::collections::BTreeMap<String, crate::config::FallbackTarget>,
        >,
    ) -> Result<Arc<ServerConfig>> {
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

        let mut alpns: Vec<Vec<u8>> = match &tls.alpn {
            Some(list) if !list.is_empty() => list.iter().map(|s| s.as_bytes().to_vec()).collect(),
            _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        if let Some(map) = fallback_for_alpn {
            for alpn in map.keys() {
                if !matches!(alpn.as_str(), "h2" | "http/1.1") {
                    let bytes = alpn.as_bytes();
                    if !alpns.iter().any(|existing| existing.as_slice() == bytes) {
                        alpns.push(bytes.to_vec());
                    }
                }
            }
        }
        cfg.alpn_protocols = alpns;
        Ok(Arc::new(cfg))
    }
}

pub use tcp_server_impl::build_server as build_tcp_server_config;

// ============================================================================
// Chrome-Shaped TCP & QUIC TLS (`shaped-rustls`) + Async TCP Stream Adapter
// ============================================================================

mod shaped_impl {
    use super::*;
    use calibox_chrome_quic::*;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::{
        ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedGroups,
        ClientHelloAdvertisedSupportedVersions, ClientHelloCertificateCompressionAlgorithms,
        ClientHelloCipherSuites, ClientHelloContext, ClientHelloCustomizer,
        ClientHelloExactExtension, ClientHelloExactExtensions, ClientHelloExtensionOrder,
        ClientHelloExtensionPlan, ClientHelloForcedExtensions, ClientHelloGreaseExtension,
        ClientHelloGreasePlan, ClientHelloKeySharePlan, ClientHelloPaddingPlan, ClientHelloPlan,
        ClientHelloRawExtension, ClientHelloRawExtensions, ClientHelloRawKeyShare,
        ClientHelloRawKeyShares, ClientHelloSupportedGroups, ClientHelloSupportedVersions,
    };
    use rustls::crypto::{
        CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
    use rustls::sign::CertifiedKey;
    use rustls::{
        CertificateCompressionAlgorithm, CipherSuite, ClientConfig, ClientConnection,
        DigitallySignedStruct, Error as RustlsError, NamedGroup, ProtocolVersion, RootCertStore,
        ServerConfig, SignatureScheme,
    };

    const EXT_STATUS_REQUEST: u16 = 0x0005;
    const EXT_EC_POINT_FORMATS: u16 = 0x000b;
    const EXT_SCT: u16 = 0x0012;
    const EXT_PADDING: u16 = 0x0015;
    const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
    const EXT_SESSION_TICKET: u16 = 0x0023;
    const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

    const DISABLED_QUIC_EXTENSIONS: [u16; 5] = [
        EXT_STATUS_REQUEST,
        EXT_EC_POINT_FORMATS,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_SESSION_TICKET,
        EXT_RENEGOTIATION_INFO,
    ];

    /// Chrome / BoringSSL / official `naive 154+` TCP TLS cipher suite order (preceded by GREASE).
    const CHROME_TCP_CIPHER_SUITES: [CipherSuite; 15] = [
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        CipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
        CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
    ];

    /// Chrome 154+ BoringSSL TCP TLS `signature_algorithms` list (preceded by GREASE).
    const CHROME_TCP_SIGNATURE_ALGORITHMS: [u16; 11] = [
        0x0904, // mldsa44
        0x0905, // mldsa65
        0x0906, // mldsa87
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
    ];

    /// `h2` ALPS extension payload (`0x44cd` `application_settings`).
    const H2_ALPS_PROTOCOLS: [u8; 5] = [0x00, 0x03, 0x02, b'h', b'2'];

    fn random_grease() -> u16 {
        let mut b = [0u8; 1];
        OsRng.fill_bytes(&mut b);
        let g = (u16::from(b[0]) & 0xf0) | 0x0a;
        (g << 8) | g
    }

    /// Shapes TCP TLS ClientHello to match Chrome / official `naiveproxy` BoringSSL:
    /// - 32-byte random legacy session ID + TLS 1.3 middlebox fake CCS
    /// - Independent RFC 8701 GREASE slots (cipher, group+key_share, version, sig, leading/trailing ext)
    /// - 15 Chrome TLS 1.3 + TLS 1.2 cipher suites
    /// - Post-quantum `X25519MLKEM768` (`0x11ec`) + `X25519` (`0x001d`) key shares
    /// - Brotli certificate compression (`0x001b`), OCSP (`0x0005`), SCT (`0x0012`), ALPS (`0x44cd`),
    ///   Chrome trust anchors (`0xca34`), and fresh X25519 GREASE ECH (`0xfe0d`)
    /// - Per-handshake random permutation of all non-GREASE middle extensions.
    #[derive(Debug)]
    struct ChromeTcpCustomizer;

    impl ClientHelloCustomizer for ChromeTcpCustomizer {
        fn build_client_hello_plan(
            &self,
            context: ClientHelloContext<'_>,
        ) -> std::result::Result<Option<ClientHelloPlan>, RustlsError> {
            if context.is_quic {
                return Ok(None);
            }

            let grease_cipher = random_grease();
            let grease_group = random_grease();
            let grease_ver = random_grease();
            let grease_sig = random_grease();
            let grease_ext1 = random_grease();
            let mut grease_ext2 = random_grease();
            if grease_ext2 == grease_ext1 {
                grease_ext2 ^= 0x1010;
            }

            let sig_byte_len = ((1 + CHROME_TCP_SIGNATURE_ALGORITHMS.len()) * 2) as u16;
            let mut signatures = Vec::with_capacity(2 + usize::from(sig_byte_len));
            signatures.extend_from_slice(&sig_byte_len.to_be_bytes());
            signatures.extend_from_slice(&grease_sig.to_be_bytes());
            for alg in CHROME_TCP_SIGNATURE_ALGORITHMS {
                signatures.extend_from_slice(&alg.to_be_bytes());
            }

            let real_groups: Vec<NamedGroup> = SUPPORTED_GROUPS.map(NamedGroup::from).into();
            let mut advertised_groups = Vec::with_capacity(1 + real_groups.len());
            advertised_groups.push(NamedGroup::from(grease_group));
            advertised_groups.extend_from_slice(&real_groups);

            let has_alpn = !context.alpn_protocols.is_empty();
            let has_h2 = context.alpn_protocols.iter().any(|p| p.as_slice() == b"h2");

            let mut raw_exts = Vec::with_capacity(2);
            if has_h2 {
                raw_exts.push(ClientHelloRawExtension::new(
                    EXT_APPLICATION_SETTINGS,
                    H2_ALPS_PROTOCOLS.to_vec(),
                )?);
            }
            raw_exts.push(ClientHelloRawExtension::new(
                EXT_TRUST_ANCHORS,
                TRUST_ANCHORS_BODY.to_vec(),
            )?);

            let exact_exts = vec![
                ClientHelloExactExtension::new(EXT_SIGNATURE_ALGORITHMS, signatures)?,
                ClientHelloExactExtension::new(EXT_ENCRYPTED_CLIENT_HELLO, grease_ech())?,
            ];

            let mut middle = Vec::with_capacity(17);
            middle.extend_from_slice(&[
                EXT_SERVER_NAME,
                EXT_EXTENDED_MASTER_SECRET,
                EXT_RENEGOTIATION_INFO,
                EXT_SUPPORTED_GROUPS,
                EXT_EC_POINT_FORMATS,
                EXT_SESSION_TICKET,
            ]);
            if has_alpn {
                middle.push(EXT_ALPN);
            }
            middle.extend_from_slice(&[
                EXT_STATUS_REQUEST,
                EXT_SIGNATURE_ALGORITHMS,
                EXT_SCT,
                EXT_KEY_SHARE,
                EXT_PSK_KEY_EXCHANGE_MODES,
                EXT_SUPPORTED_VERSIONS,
                EXT_CERTIFICATE_COMPRESSION,
            ]);
            if has_h2 {
                middle.push(EXT_APPLICATION_SETTINGS);
            }
            middle.extend_from_slice(&[EXT_TRUST_ANCHORS, EXT_ENCRYPTED_CLIENT_HELLO]);
            middle.shuffle(&mut OsRng);

            let middle_len = middle.len();
            let mut order = middle;
            order.push(EXT_PADDING);

            let forced = ClientHelloForcedExtensions::new()
                .with_renegotiation_info_empty()
                .with_session_ticket_request()
                .with_signed_certificate_timestamp_empty();

            let grease = ClientHelloGreasePlan::new(grease_cipher)?
                .with_cipher_suite_position(0)
                .with_extension(ClientHelloGreaseExtension::new(grease_ext1, 0, Vec::new())?)?
                .with_extension(ClientHelloGreaseExtension::new(
                    grease_ext2,
                    middle_len,
                    vec![0],
                )?)?;

            let plan = ClientHelloPlan::new()
                .with_advertised_cipher_suites(ClientHelloAdvertisedCipherSuites::try_from(
                    CHROME_TCP_CIPHER_SUITES.to_vec(),
                )?)
                .with_supported_versions(ClientHelloSupportedVersions::try_from(vec![
                    ProtocolVersion::TLSv1_3,
                    ProtocolVersion::TLSv1_2,
                ])?)
                .with_advertised_supported_versions(
                    ClientHelloAdvertisedSupportedVersions::try_from(vec![
                        ProtocolVersion::from(grease_ver),
                        ProtocolVersion::TLSv1_3,
                        ProtocolVersion::TLSv1_2,
                    ])?,
                )
                .with_supported_groups(ClientHelloSupportedGroups::try_from(real_groups)?)
                .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(
                    advertised_groups,
                )?)
                .with_key_share_plan(ClientHelloKeySharePlan::try_from(
                    KEY_SHARES.map(NamedGroup::from).to_vec(),
                )?)
                .with_raw_key_shares(ClientHelloRawKeyShares::try_from(vec![
                    ClientHelloRawKeyShare::new_at(0, NamedGroup::from(grease_group), vec![0])?,
                ])?)
                .with_certificate_compression_algorithms(
                    ClientHelloCertificateCompressionAlgorithms::try_from(vec![
                        CertificateCompressionAlgorithm::Brotli,
                    ])?,
                )
                .with_forced_extensions(forced)
                .with_raw_extensions(ClientHelloRawExtensions::try_from(raw_exts)?)
                .with_exact_extensions(ClientHelloExactExtensions::try_from(exact_exts)?)
                .with_grease(grease)
                .with_extension_order(ClientHelloExtensionOrder::try_from(order)?)
                .with_padding(ClientHelloPaddingPlan::boringssl(0)?);

            Ok(Some(plan))
        }
    }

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
                    ProtocolVersion::TLSv1_3,
                ])?)
                .with_advertised_supported_versions(
                    ClientHelloAdvertisedSupportedVersions::try_from(vec![
                        ProtocolVersion::TLSv1_3,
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
            (Some(path), None) => parse_certs_pem(
                &fs::read(path).with_context(|| format!("read naive cert '{}'", path.display()))?,
            ),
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
            (Some(path), None) => parse_key_pem(
                &fs::read(path).with_context(|| format!("read naive key '{}'", path.display()))?,
            ),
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

    fn build_server_verifier(
        tls: &ClientTls,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ServerCertVerifier>> {
        let inner_verifier: Arc<dyn ServerCertVerifier> = if tls.disable_cert_verify {
            Arc::new(InsecureVerifier(Arc::clone(provider)))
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
                for cert in parse_certs_pem(lines.join("\n").as_bytes())? {
                    roots.add(cert).context("add naive inline ca cert")?;
                }
            }
            if roots.is_empty() {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
                .build()
                .context("build naive webpki server verifier")?
        };

        if let Some(pins) = tls.pin_sha256.as_ref().filter(|p| !p.is_empty()) {
            Ok(Arc::new(PinnedVerifier {
                inner: inner_verifier,
                pins: parse_pins(pins)?,
            }))
        } else {
            Ok(inner_verifier)
        }
    }

    fn decode_ech_config(raw_ech: &str) -> Result<rustls::client::EchConfig> {
        let cleaned: String = raw_ech
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .context("invalid naive ech-config base64")?;
        let ech_bytes = rustls::pki_types::EchConfigListBytes::from(decoded);
        rustls::client::EchConfig::new(ech_bytes, aws_lc_rs::hpke::ALL_SUPPORTED_SUITES)
            .context("invalid naive ech-config")
    }

    pub fn build_tcp_client(tls: &ClientTls) -> Result<Arc<ClientConfig>> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let client_auth = load_optional_client_auth(tls)?;
        let verifier = build_server_verifier(tls, &provider)?;

        let has_real_ech = tls
            .ech_config
            .as_ref()
            .is_some_and(|s| !s.trim().is_empty());
        let builder = ClientConfig::builder_with_provider(provider);
        let builder =
            if let Some(raw_ech) = tls.ech_config.as_ref().filter(|s| !s.trim().is_empty()) {
                builder
                    .with_ech(rustls::client::EchMode::Enable(decode_ech_config(raw_ech)?))
                    .context("enable naive ech")?
            } else {
                builder
                    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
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

        // Chrome / official NaiveProxy advertises `["h2", "http/1.1"]` in TLS ALPN by default
        // and verifies negotiated `"h2"` after handshake. Explicit `tls.alpn` overrides this list.
        cfg.alpn_protocols = match &tls.alpn {
            Some(list) if !list.is_empty() => list.iter().map(|s| s.as_bytes().to_vec()).collect(),
            _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        if tls.disable_sni {
            cfg.enable_sni = false;
        }
        if !has_real_ech && !tls.disable_sni {
            cfg.resumption = rustls::client::Resumption::disabled();
            cfg.cert_decompressors
                .retain(|d| d.algorithm() == CertificateCompressionAlgorithm::Brotli);
            cfg.client_hello_customizer = Some(Arc::new(ChromeTcpCustomizer));
        }
        Ok(Arc::new(cfg))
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
        let verifier = build_server_verifier(tls, &provider)?;

        let has_real_ech = tls
            .ech_config
            .as_ref()
            .is_some_and(|s| !s.trim().is_empty());
        let builder = ClientConfig::builder_with_provider(provider);
        let builder =
            if let Some(raw_ech) = tls.ech_config.as_ref().filter(|s| !s.trim().is_empty()) {
                builder.with_ech(rustls::client::EchMode::Enable(decode_ech_config(raw_ech)?))?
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
        let chrome = !has_real_ech && !tls.disable_sni;
        if chrome {
            cfg.resumption = rustls::client::Resumption::disabled();
            cfg.cert_decompressors
                .retain(|d| d.algorithm() == CertificateCompressionAlgorithm::Brotli);
            cfg.client_hello_customizer = Some(Arc::new(ChromeQuicCustomizer));
        }

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
            .context("build naive QUIC client crypto")?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        if chrome {
            client_cfg.initial_dst_cid_provider(Arc::new(|| {
                use quinn::ConnectionIdGenerator as _;
                quinn_proto::RandomConnectionIdGenerator::new(INITIAL_CONNECTION_ID_LEN)
                    .generate_cid()
            }));
        }

        let mut transport = quinn_proto::TransportConfig::default();
        if chrome {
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

    // ------------------------------------------------------------------------
    // Async Tokio Adapter for `shaped-rustls` TCP Client Connections
    // ------------------------------------------------------------------------

    struct SyncReadAdapter<'a, 'b, IO> {
        io: &'a mut IO,
        cx: &'a mut TaskContext<'b>,
    }

    impl<IO: AsyncRead + Unpin> io::Read for SyncReadAdapter<'_, '_, IO> {
        fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
            let mut buf = ReadBuf::new(dst);
            match Pin::new(&mut *self.io).poll_read(self.cx, &mut buf) {
                Poll::Ready(Ok(())) => Ok(buf.filled().len()),
                Poll::Ready(Err(e)) => Err(e),
                Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            }
        }
    }

    struct SyncWriteAdapter<'a, 'b, IO> {
        io: &'a mut IO,
        cx: &'a mut TaskContext<'b>,
    }

    impl<IO: AsyncWrite + Unpin> io::Write for SyncWriteAdapter<'_, '_, IO> {
        fn write(&mut self, src: &[u8]) -> io::Result<usize> {
            match Pin::new(&mut *self.io).poll_write(self.cx, src) {
                Poll::Ready(res) => res,
                Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            }
        }

        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            match Pin::new(&mut *self.io).poll_write_vectored(self.cx, bufs) {
                Poll::Ready(res) => res,
                Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            match Pin::new(&mut *self.io).poll_flush(self.cx) {
                Poll::Ready(res) => res,
                Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            }
        }
    }

    /// Async TLS client connector backed by `shaped-rustls` so TCP/H2 connections
    /// carry the Chrome ClientHello plan.
    #[derive(Clone)]
    pub struct ShapedClientTlsConnector {
        config: Arc<ClientConfig>,
    }

    impl From<Arc<ClientConfig>> for ShapedClientTlsConnector {
        fn from(config: Arc<ClientConfig>) -> Self {
            Self { config }
        }
    }

    impl ShapedClientTlsConnector {
        pub async fn connect<IO>(
            &self,
            sni: ServerName<'static>,
            io: IO,
        ) -> io::Result<ShapedClientTlsStream<IO>>
        where
            IO: AsyncRead + AsyncWrite + Unpin,
        {
            let conn = ClientConnection::new(Arc::clone(&self.config), sni)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let mut stream = Some(ShapedClientTlsStream {
                io,
                conn,
                eof: false,
                need_flush: false,
                write_closed: false,
            });
            poll_fn(|cx| {
                let s = stream
                    .as_mut()
                    .expect("ShapedClientTlsConnector polled after completion");
                ready!(s.poll_handshake(cx))?;
                Poll::Ready(Ok(stream.take().expect("stream present")))
            })
            .await
        }
    }

    pub struct ShapedClientTlsStream<IO> {
        io: IO,
        conn: ClientConnection,
        eof: bool,
        need_flush: bool,
        write_closed: bool,
    }

    impl<IO> ShapedClientTlsStream<IO> {
        pub fn alpn_protocol(&self) -> Option<&[u8]> {
            self.conn.alpn_protocol()
        }
    }

    impl<IO: AsyncRead + AsyncWrite + Unpin> ShapedClientTlsStream<IO> {
        fn write_tls_once(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<usize>> {
            let mut writer = SyncWriteAdapter {
                io: &mut self.io,
                cx,
            };
            match self.conn.write_tls(&mut writer) {
                Ok(n) => {
                    if n > 0 {
                        self.need_flush = true;
                    }
                    Poll::Ready(Ok(n))
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            }
        }

        fn read_tls_once(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<usize>> {
            let mut reader = SyncReadAdapter {
                io: &mut self.io,
                cx,
            };
            let n = match self.conn.read_tls(&mut reader) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            };
            if let Err(tls_err) = self.conn.process_new_packets() {
                let _ = self.write_tls_once(cx);
                if self.need_flush {
                    let _ = Pin::new(&mut self.io).poll_flush(cx);
                }
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, tls_err)));
            }
            // Opportunistically flush post-handshake responses (e.g. KeyUpdate).
            while self.conn.wants_write() {
                match self.write_tls_once(cx) {
                    Poll::Ready(Ok(0)) | Poll::Pending | Poll::Ready(Err(_)) => break,
                    Poll::Ready(Ok(_)) => {}
                }
            }
            if self.need_flush && Pin::new(&mut self.io).poll_flush(cx).is_ready() {
                self.need_flush = false;
            }
            Poll::Ready(Ok(n))
        }

        fn poll_handshake(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            loop {
                let mut write_blocked = false;
                let mut read_blocked = false;

                while self.conn.wants_write() {
                    match self.write_tls_once(cx) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Pending => {
                            write_blocked = true;
                            break;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }

                if self.need_flush {
                    match Pin::new(&mut self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => write_blocked = true,
                    }
                }

                if !self.conn.is_handshaking() && !self.conn.wants_write() && !self.need_flush {
                    return Poll::Ready(Ok(()));
                }

                while !self.eof && self.conn.wants_read() {
                    match self.read_tls_once(cx) {
                        Poll::Ready(Ok(0)) => {
                            self.eof = true;
                            break;
                        }
                        Poll::Ready(Ok(_)) => {
                            if !self.conn.is_handshaking() || self.conn.wants_write() {
                                break;
                            }
                        }
                        Poll::Pending => {
                            read_blocked = true;
                            break;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }

                if self.conn.wants_write() || self.need_flush {
                    if !write_blocked {
                        continue;
                    }
                    return Poll::Pending;
                }
                if !self.conn.is_handshaking() {
                    return Poll::Ready(Ok(()));
                }
                if self.eof {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "naive TLS handshake EOF",
                    )));
                }
                if write_blocked || read_blocked {
                    return Poll::Pending;
                }
            }
        }
    }

    impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShapedClientTlsStream<IO> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let this = self.as_mut().get_mut();
            let mut io_pending = false;

            while !this.eof && this.conn.wants_read() {
                match this.read_tls_once(cx) {
                    Poll::Ready(Ok(0)) => {
                        this.eof = true;
                        break;
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Pending => {
                        io_pending = true;
                        break;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }

            let mut reader = this.conn.reader();
            match reader.fill_buf() {
                Ok(chunk) => {
                    let take = buf.remaining().min(chunk.len());
                    buf.put_slice(&chunk[..take]);
                    reader.consume(take);
                    Poll::Ready(Ok(()))
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !io_pending {
                        cx.waker().wake_by_ref();
                    }
                    Poll::Pending
                }
                Err(e) => Poll::Ready(Err(e)),
            }
        }
    }

    impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ShapedClientTlsStream<IO> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let this = self.as_mut().get_mut();
            let mut pos = 0;

            while pos < buf.len() {
                let mut blocked = false;
                let n = this.conn.writer().write(&buf[pos..])?;
                pos += n;

                while this.conn.wants_write() {
                    match this.write_tls_once(cx) {
                        Poll::Ready(Ok(0)) | Poll::Pending => {
                            blocked = true;
                            break;
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }

                if blocked {
                    return if pos == 0 {
                        Poll::Pending
                    } else {
                        Poll::Ready(Ok(pos))
                    };
                }
                if n == 0 {
                    break;
                }
            }
            Poll::Ready(Ok(pos))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            if bufs.iter().all(|b| b.is_empty()) {
                return Poll::Ready(Ok(0));
            }
            let this = self.as_mut().get_mut();
            loop {
                let mut blocked = false;
                let written = this.conn.writer().write_vectored(bufs)?;

                while this.conn.wants_write() {
                    match this.write_tls_once(cx) {
                        Poll::Ready(Ok(0)) | Poll::Pending => {
                            blocked = true;
                            break;
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }

                return match (written, blocked) {
                    (0, true) => Poll::Pending,
                    (0, false) => continue,
                    (n, _) => Poll::Ready(Ok(n)),
                };
            }
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();
            while this.conn.wants_write() {
                if ready!(this.write_tls_once(cx))? == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
            }
            ready!(Pin::new(&mut this.io).poll_flush(cx))?;
            this.need_flush = false;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();
            if !this.write_closed {
                this.conn.send_close_notify();
                this.write_closed = true;
            }
            while this.conn.wants_write() {
                match this.write_tls_once(cx) {
                    Poll::Ready(Ok(0)) => break,
                    Poll::Ready(Ok(_)) => {}
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e))
                        if matches!(
                            e.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
                        ) =>
                    {
                        break;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            Pin::new(&mut this.io).poll_shutdown(cx)
        }
    }
}

pub use shaped_impl::{
    EmptyCidGenerator, ShapedClientTlsConnector, ShapedClientTlsStream,
    build_quic_client as build_quic_client_config, build_quic_server as build_quic_server_config,
    build_tcp_client as build_tcp_client_config,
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
