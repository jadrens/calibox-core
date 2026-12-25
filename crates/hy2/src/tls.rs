use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    version::TLS13,
};
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, prelude::FromDer};

use crate::{Inbound, Proxy, obfs::Obfs};

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    ensure!(!certs.is_empty(), "empty HY2 certificate file");
    Ok(certs)
}

fn inline_certificates(lines: &[String]) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(lines.join("\n").as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(!certs.is_empty(), "empty HY2 inline certificate");
    Ok(certs)
}

fn load_optional_cert_source(
    file: Option<&Path>,
    inline: Option<&[String]>,
    label: &str,
) -> Result<Option<Vec<CertificateDer<'static>>>> {
    match (file, inline) {
        (None, None) => Ok(None),
        (Some(path), None) => certificates(path).map(Some),
        (None, Some(lines)) => inline_certificates(lines).map(Some),
        (Some(_), Some(_)) => anyhow::bail!("HY2 {label}-file and {label} are mutually exclusive"),
    }
}

fn load_cert_source(
    file: Option<&Path>,
    inline: Option<&[String]>,
    label: &str,
) -> Result<Vec<CertificateDer<'static>>> {
    load_optional_cert_source(file, inline, label)?
        .with_context(|| format!("expected one HY2 {label} source"))
}

fn load_key_source(
    file: Option<&Path>,
    inline: Option<&[String]>,
    label: &str,
) -> Result<PrivateKeyDer<'static>> {
    match (file, inline) {
        (Some(path), None) => Ok(PrivateKeyDer::from_pem_file(path)?),
        (None, Some(lines)) => Ok(PrivateKeyDer::from_pem_slice(lines.join("\n").as_bytes())?),
        _ => anyhow::bail!("expected one HY2 {label} source"),
    }
}

fn resolve_alpn(alpn: Option<&[String]>) -> Result<Vec<Vec<u8>>> {
    let Some(list) = alpn else {
        return Ok(vec![b"h3".to_vec()]);
    };
    ensure!(!list.is_empty(), "HY2 tls alpn cannot be empty");
    let mut protocols = Vec::with_capacity(list.len());
    for item in list {
        ensure!(
            !item.is_empty() && item.len() <= 255,
            "invalid HY2 tls alpn entry"
        );
        protocols.push(item.as_bytes().to_vec());
    }
    Ok(protocols)
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum SniPattern {
    Exact(String),
    Wildcard(String),
}

fn parse_sni_pattern(raw: &str) -> Result<SniPattern> {
    ensure!(
        !raw.is_empty() && !raw.chars().any(|c| c.is_whitespace() || c.is_control()),
        "invalid HY2 TLS server name"
    );
    let normalized = raw.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = normalized.strip_prefix("*.") {
        ensure!(
            !suffix.is_empty()
                && !suffix.contains('*')
                && !suffix.starts_with('.')
                && !suffix.ends_with('.')
                && !suffix.contains(".."),
            "invalid HY2 TLS wildcard server name"
        );
        Ok(SniPattern::Wildcard(suffix.to_owned()))
    } else {
        ensure!(
            !normalized.is_empty()
                && !normalized.contains('*')
                && !normalized.starts_with('.')
                && !normalized.ends_with('.')
                && !normalized.contains(".."),
            "invalid HY2 TLS server name"
        );
        Ok(SniPattern::Exact(normalized))
    }
}

fn extract_cert_sni_patterns(leaf_der: &[u8]) -> Result<Vec<SniPattern>> {
    let (_, cert) =
        X509Certificate::from_der(leaf_der).context("invalid HY2 leaf X.509 certificate")?;
    let mut patterns = Vec::new();
    let mut seen = HashSet::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .context("invalid HY2 certificate SAN extension")?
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

pub fn server(config: &Inbound) -> Result<quinn::ServerConfig> {
    ensure!(
        !config.tls.certs.is_empty(),
        "expected at least one HY2 certificate"
    );
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut default = None;
    let mut exact = HashMap::new();
    let mut wildcards = HashMap::new();

    for (index, pair) in config.tls.certs.iter().enumerate() {
        let certs = load_cert_source(
            pair.cert_file.as_deref(),
            pair.cert.as_deref(),
            "certificate",
        )?;
        let key = load_key_source(pair.key_file.as_deref(), pair.key.as_deref(), "key")?;
        let certified = Arc::new(
            CertifiedKey::from_der(certs, key, &provider)
                .context("invalid HY2 certificate or private key")?,
        );
        let patterns = if let Some(explicit) = &pair.server_names {
            ensure!(
                !explicit.is_empty(),
                "HY2 tls.certs[].server-names cannot be empty"
            );
            let mut parsed = Vec::with_capacity(explicit.len());
            let mut seen_local = HashSet::new();
            for name in explicit {
                let pattern = parse_sni_pattern(name)?;
                ensure!(
                    seen_local.insert(pattern.clone()),
                    "duplicate HY2 TLS server name"
                );
                parsed.push(pattern);
            }
            parsed
        } else {
            extract_cert_sni_patterns(certified.cert[0].as_ref())?
        };
        if config.tls.certs.len() > 1 && index > 0 {
            ensure!(
                !patterns.is_empty(),
                "non-default HY2 certificate has no DNS SAN/CN or server-names"
            );
        }
        for pattern in patterns {
            match pattern {
                SniPattern::Exact(name) => {
                    ensure!(
                        exact.insert(name, certified.clone()).is_none(),
                        "duplicate HY2 TLS server name"
                    );
                }
                SniPattern::Wildcard(suffix) => {
                    ensure!(
                        wildcards.insert(suffix, certified.clone()).is_none(),
                        "duplicate HY2 TLS server name"
                    );
                }
            }
        }
        if default.is_none() {
            default = Some(certified);
        }
    }

    let resolver = Arc::new(SniCertResolver {
        default: default.context("expected at least one HY2 certificate")?,
        exact,
        wildcards,
    });
    let client_ca = load_optional_cert_source(
        config.tls.client_ca_file.as_deref(),
        config.tls.client_ca.as_deref(),
        "client-ca",
    )?;
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])?;
    let builder = if let Some(ca_certs) = client_ca {
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert)?;
        }
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut tls = builder.with_cert_resolver(resolver);
    tls.alpn_protocols = resolve_alpn(config.tls.alpn.as_deref())?;
    if config.quic.enable_zero_rtt {
        // Uses rustls's default stateless Ticketer without single-use anti-replay tracking,
        // matching Xray's 0-RTT baseline.
        tls.max_early_data_size = u32::MAX;
    }
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server.transport_config(config.quic.transport(
        false,
        config.quic.enable_zero_rtt,
        config.obfs().map(Obfs::max_packet_size),
    )?);
    Ok(server)
}

pub fn client(config: &Proxy) -> Result<quinn::ClientConfig> {
    let options = &config.tls;
    ServerName::try_from(
        options
            .server_name
            .as_ref()
            .unwrap_or(&config.server)
            .as_str(),
    )
    .context("invalid HY2 TLS server name")?;
    let has_client_cert = options.client_cert_file.is_some() || options.client_cert.is_some();
    let has_client_key = options.client_key_file.is_some() || options.client_key.is_some();
    let client_auth = if !has_client_cert && !has_client_key {
        None
    } else {
        ensure!(
            (options.client_cert_file.is_some() ^ options.client_cert.is_some())
                && (options.client_key_file.is_some() ^ options.client_key.is_some()),
            "HY2 client mTLS requires one certificate source and one key source"
        );
        Some((
            load_cert_source(
                options.client_cert_file.as_deref(),
                options.client_cert.as_deref(),
                "client certificate",
            )?,
            load_key_source(
                options.client_key_file.as_deref(),
                options.client_key.as_deref(),
                "client key",
            )?,
        ))
    };
    let provider = Arc::new(aws_lc_rs::default_provider());
    let pin = options.pin_sha256.as_deref().map(pin).transpose()?;
    let verifier: Arc<dyn ServerCertVerifier> = if options.skip_cert_verify {
        ensure!(
            options.ca_file.is_none() && options.ca.is_none(),
            "HY2 ca-file and ca have no effect with disable-cert-verify"
        );
        Arc::new(Unverified(provider.clone()))
    } else {
        let mut roots = RootCertStore::empty();
        let ca = load_optional_cert_source(options.ca_file.as_deref(), options.ca.as_deref(), "ca")
            .context("reading HY2 CA bundle")?;
        if let Some(ca) = ca {
            for cert in ca {
                roots.add(cert)?;
            }
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?
    };
    let verifier = match pin {
        Some(digest) => Arc::new(Pinned {
            inner: verifier,
            digest,
            provider: provider.clone(),
        }),
        None => verifier,
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = if let Some(raw_ech) = &options.ech_config {
        let cleaned: String = raw_ech
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        ensure!(!cleaned.is_empty(), "empty HY2 ech-config");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .context("invalid HY2 ech-config base64")?;
        let ech_bytes = rustls::pki_types::EchConfigListBytes::from(decoded);
        let ech = rustls::client::EchConfig::new(ech_bytes, aws_lc_rs::hpke::ALL_SUPPORTED_SUITES)
            .context("invalid HY2 ech-config")?;
        builder.with_ech(rustls::client::EchMode::Enable(ech))?
    } else {
        builder.with_protocol_versions(&[&TLS13])?
    };
    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut tls = match client_auth {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key)?,
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = resolve_alpn(options.alpn.as_deref())?;
    tls.enable_early_data = config.quic.enable_zero_rtt;
    let chrome = config.quic.chrome(config.quic.enable_zero_rtt) && options.ech_config.is_none();
    if chrome {
        tls.resumption = rustls::client::Resumption::disabled();
        tls.cert_decompressors
            .retain(|d| d.algorithm() == rustls::CertificateCompressionAlgorithm::Brotli);
        tls.client_hello_customizer = Some(Arc::new(crate::chrome::ChromeQuicHello));
    }
    let mut client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    if chrome {
        client.initial_dst_cid_provider(Arc::new(|| {
            use quinn::ConnectionIdGenerator;
            quinn_proto::RandomConnectionIdGenerator::new(
                calibox_chrome_quic::INITIAL_CONNECTION_ID_LEN,
            )
            .generate_cid()
        }));
    }
    client.transport_config(config.quic.transport(
        true,
        config.chrome_suppressed(),
        config.obfs().map(Obfs::max_packet_size),
    )?);
    Ok(client)
}

/// A SHA-256 certificate fingerprint: 64 hex digits, colons allowed.
fn pin(text: &str) -> Result<[u8; 32]> {
    let digits: Vec<u8> = text.bytes().filter(|b| *b != b':').collect();
    ensure!(digits.len() == 64, "HY2 pin-sha256 must be 32 bytes of hex");
    let mut digest = [0u8; 32];
    for (byte, pair) in digest.iter_mut().zip(digits.as_chunks::<2>().0) {
        let pair = std::str::from_utf8(pair).context("invalid HY2 pin-sha256")?;
        *byte = u8::from_str_radix(pair, 16).context("invalid HY2 pin-sha256")?;
    }
    Ok(digest)
}

fn sha256(provider: &CryptoProvider, data: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    provider
        .cipher_suites
        .iter()
        .filter_map(|suite| suite.tls13())
        .map(|suite| suite.common.hash_provider)
        .find(|hash| hash.algorithm() == rustls::crypto::hash::HashAlgorithm::SHA256)
        .map(|hash| hash.hash(data).as_ref().to_vec())
        .ok_or_else(|| rustls::Error::General("SHA-256 unavailable".into()))
}

/// `disable-cert-verify`: accepts any certificate chain and name. The handshake
/// signature is still checked, so the peer holds the key of what it presents.
#[derive(Debug)]
struct Unverified(Arc<CryptoProvider>);

impl ServerCertVerifier for Unverified {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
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
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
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

/// `pin-sha256`: the leaf certificate must also match the fingerprint.
#[derive(Debug)]
struct Pinned {
    inner: Arc<dyn ServerCertVerifier>,
    digest: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        use subtle::ConstantTimeEq;
        let actual = sha256(&self.provider, end_entity)?;
        if !bool::from(actual.ct_eq(&self.digest)) {
            return Err(rustls::Error::General(
                "certificate does not match pin-sha256".into(),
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
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
