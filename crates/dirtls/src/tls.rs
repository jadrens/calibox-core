use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme,
    client::{
        EchConfig, EchMode, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, EchConfigListBytes, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier},
    sign::CertifiedKey,
};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream as ClientTlsStream, server::TlsStream as ServerTlsStream};
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, prelude::FromDer};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ServerTls {
    pub certs: Vec<Certificate>,
    pub alpn: Option<Vec<String>>,
    pub client_ca_file: Option<PathBuf>,
    pub client_ca: Option<Vec<String>>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Certificate {
    pub cert: Option<Vec<String>>,
    pub key: Option<Vec<String>>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub server_names: Option<Vec<String>>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ClientTls {
    pub server_name: Option<String>,
    pub ca_file: Option<PathBuf>,
    pub ca: Option<Vec<String>>,
    #[serde(default, rename = "disable-cert-verify")]
    pub skip_cert_verify: bool,
    pub alpn: Option<Vec<String>>,
    pub client_cert_file: Option<PathBuf>,
    pub client_key_file: Option<PathBuf>,
    pub client_cert: Option<Vec<String>>,
    pub client_key: Option<Vec<String>>,
    pub ech_config: Option<String>,
}

#[derive(Clone)]
pub(crate) struct TlsAcceptorWrap(TlsAcceptor);

impl TlsAcceptorWrap {
    pub(crate) async fn accept<S>(&self, stream: S) -> Result<ServerTlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        Ok(self.0.accept(stream).await?)
    }
}

#[derive(Clone)]
pub(crate) struct TlsConnectorWrap(TlsConnector, ServerName<'static>);

impl TlsConnectorWrap {
    pub(crate) fn server_name(&self) -> std::borrow::Cow<'_, str> {
        self.1.to_str()
    }

    pub(crate) async fn connect<S>(&self, stream: S) -> Result<ClientTlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.connect_with_name(self.1.clone(), stream).await
    }

    pub(crate) async fn connect_with_name<S>(
        &self,
        domain: ServerName<'static>,
        stream: S,
    ) -> Result<ClientTlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        Ok(self.0.connect(domain, stream).await?)
    }
}

fn load_certs_from_file(path: &Path, label: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("failed to open {label} certificate file"))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("invalid {label} certificate PEM"))?;
    ensure!(!certs.is_empty(), "empty {label} certificate file");
    Ok(certs)
}

fn load_certs_from_lines(lines: &[String], label: &str) -> Result<Vec<CertificateDer<'static>>> {
    let pem = lines.join("\n");
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("invalid {label} inline certificate PEM"))?;
    ensure!(!certs.is_empty(), "empty {label} inline certificate");
    Ok(certs)
}

fn load_cert_source(
    file: Option<&PathBuf>,
    inline: Option<&Vec<String>>,
    label: &str,
) -> Result<Vec<CertificateDer<'static>>> {
    match (file, inline) {
        (Some(path), None) => load_certs_from_file(path, label),
        (None, Some(lines)) => load_certs_from_lines(lines, label),
        _ => bail!("expected exactly one {label} certificate source"),
    }
}

fn load_key_source(
    file: Option<&PathBuf>,
    inline: Option<&Vec<String>>,
    label: &str,
) -> Result<PrivateKeyDer<'static>> {
    match (file, inline) {
        (Some(path), None) => PrivateKeyDer::from_pem_file(path)
            .with_context(|| format!("invalid {label} private key file")),
        (None, Some(lines)) => PrivateKeyDer::from_pem_slice(lines.join("\n").as_bytes())
            .with_context(|| format!("invalid {label} inline private key")),
        _ => bail!("expected exactly one {label} private key source"),
    }
}

fn validate_alpn(alpn: &Option<Vec<String>>) -> Result<Vec<Vec<u8>>> {
    let Some(list) = alpn else {
        return Ok(Vec::new());
    };
    ensure!(!list.is_empty(), "TLS alpn cannot be empty");
    let mut protocols = Vec::with_capacity(list.len());
    for entry in list {
        ensure!(!entry.is_empty(), "TLS alpn entry cannot be empty");
        protocols.push(entry.as_bytes().to_vec());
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
        "invalid TLS server name"
    );
    let normalized = raw.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = normalized.strip_prefix("*.") {
        ensure!(
            !suffix.is_empty()
                && !suffix.contains('*')
                && !suffix.starts_with('.')
                && !suffix.ends_with('.')
                && !suffix.contains(".."),
            "invalid TLS wildcard server name"
        );
        Ok(SniPattern::Wildcard(suffix.to_owned()))
    } else {
        ensure!(
            !normalized.is_empty()
                && !normalized.contains('*')
                && !normalized.starts_with('.')
                && !normalized.ends_with('.')
                && !normalized.contains(".."),
            "invalid TLS server name"
        );
        Ok(SniPattern::Exact(normalized))
    }
}

fn extract_cert_sni_patterns(leaf_der: &[u8]) -> Result<Vec<SniPattern>> {
    let (_, cert) =
        X509Certificate::from_der(leaf_der).context("invalid leaf X.509 certificate")?;
    let mut patterns = Vec::new();
    let mut seen = HashSet::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .context("invalid certificate SAN extension")?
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

/// Loads the certificates of a server and picks one by the requested name.
pub fn server_acceptor(tls: &ServerTls) -> Result<TlsAcceptor> {
    Ok(build_acceptor(tls)?.0)
}

pub(crate) fn build_acceptor(tls: &ServerTls) -> Result<TlsAcceptorWrap> {
    ensure!(!tls.certs.is_empty(), "tls.certs cannot be empty");
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut default = None;
    let mut exact = HashMap::new();
    let mut wildcards = HashMap::new();

    for (index, entry) in tls.certs.iter().enumerate() {
        let certs = load_cert_source(entry.cert_file.as_ref(), entry.cert.as_ref(), "server")?;
        let key = load_key_source(entry.key_file.as_ref(), entry.key.as_ref(), "server")?;
        let certified = Arc::new(
            CertifiedKey::from_der(certs, key, &provider)
                .context("invalid server certificate or private key")?,
        );
        let patterns = if let Some(explicit) = &entry.server_names {
            ensure!(
                !explicit.is_empty(),
                "tls.certs[].server-names cannot be empty"
            );
            let mut parsed = Vec::with_capacity(explicit.len());
            let mut seen_local = HashSet::new();
            for name in explicit {
                let pattern = parse_sni_pattern(name)?;
                ensure!(
                    seen_local.insert(pattern.clone()),
                    "duplicate TLS server-name in certificate"
                );
                parsed.push(pattern);
            }
            parsed
        } else {
            extract_cert_sni_patterns(certified.cert[0].as_ref())?
        };
        if tls.certs.len() > 1 && index > 0 {
            ensure!(
                !patterns.is_empty(),
                "non-default server certificate has no DNS SAN/CN or server-names"
            );
        }
        for pattern in patterns {
            match pattern {
                SniPattern::Exact(name) => {
                    ensure!(
                        exact.insert(name, certified.clone()).is_none(),
                        "duplicate TLS server name across certificates"
                    );
                }
                SniPattern::Wildcard(suffix) => {
                    ensure!(
                        wildcards.insert(suffix, certified.clone()).is_none(),
                        "duplicate TLS wildcard server name across certificates"
                    );
                }
            }
        }
        if default.is_none() {
            default = Some(certified);
        }
    }

    let verifier = match (&tls.client_ca_file, &tls.client_ca) {
        (Some(_), Some(_)) => bail!("client-ca-file and client-ca are mutually exclusive"),
        (None, None) => WebPkiClientVerifier::no_client_auth(),
        (file, inline) => {
            let ca_certs = load_cert_source(file.as_ref(), inline.as_ref(), "client CA")?;
            let mut roots = RootCertStore::empty();
            for cert in ca_certs {
                roots.add(cert).context("invalid client CA certificate")?;
            }
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .context("failed to build mTLS client certificate verifier")?
        }
    };

    let resolver = Arc::new(SniCertResolver {
        default: default.context("tls.certs cannot be empty")?,
        exact,
        wildcards,
    });
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    config.alpn_protocols = validate_alpn(&tls.alpn)?;
    Ok(TlsAcceptorWrap(TlsAcceptor::from(Arc::new(config))))
}

fn decode_ech_config(raw: &str) -> Result<EchConfig> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    ensure!(!cleaned.is_empty(), "TLS ech-config cannot be empty");
    let bytes = if cleaned.contains('=') {
        base64::engine::general_purpose::STANDARD.decode(&cleaned)
    } else {
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned)
    }
    .context("invalid Base64 in TLS ech-config")?;
    EchConfig::new(
        EchConfigListBytes::from(bytes),
        aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .context("invalid TLS ECHConfigList")
}

pub(crate) fn build_connector(tls: &ClientTls, default_server: &str) -> Result<TlsConnectorWrap> {
    let sni = tls.server_name.as_deref().unwrap_or(default_server);
    let server_name =
        ServerName::try_from(sni.to_owned()).map_err(|_| anyhow::anyhow!("invalid TLS server-name"))?;

    if tls.skip_cert_verify {
        ensure!(
            tls.ca_file.is_none() && tls.ca.is_none(),
            "ca-file and ca cannot be combined with disable-cert-verify"
        );
    } else {
        ensure!(
            !(tls.ca_file.is_some() && tls.ca.is_some()),
            "ca-file and ca are mutually exclusive"
        );
    }

    let has_client_cert = tls.client_cert_file.is_some() || tls.client_cert.is_some();
    let has_client_key = tls.client_key_file.is_some() || tls.client_key.is_some();
    ensure!(
        has_client_cert == has_client_key,
        "client certificate and client private key must both be provided"
    );

    let provider = Arc::new(aws_lc_rs::default_provider());
    let base_builder = ClientConfig::builder_with_provider(provider.clone());
    let versioned = match tls.ech_config.as_deref() {
        Some(raw) => base_builder
            .with_ech(EchMode::Enable(decode_ech_config(raw)?))
            .context("failed to configure TLS ECH")?,
        None => base_builder.with_safe_default_protocol_versions()?,
    };

    let with_verifier = if tls.skip_cert_verify {
        versioned
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier(provider)))
    } else {
        let mut roots = RootCertStore::empty();
        if tls.ca_file.is_some() || tls.ca.is_some() {
            let ca_certs =
                load_cert_source(tls.ca_file.as_ref(), tls.ca.as_ref(), "trusted CA")?;
            for cert in ca_certs {
                roots.add(cert).context("invalid CA certificate")?;
            }
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("failed to build TLS server certificate verifier")?;
        versioned.with_webpki_verifier(verifier)
    };

    let mut config = if has_client_cert {
        let certs = load_cert_source(
            tls.client_cert_file.as_ref(),
            tls.client_cert.as_ref(),
            "client",
        )?;
        let key = load_key_source(
            tls.client_key_file.as_ref(),
            tls.client_key.as_ref(),
            "client",
        )?;
        with_verifier
            .with_client_auth_cert(certs, key)
            .context("invalid client certificate or private key")?
    } else {
        with_verifier.with_no_client_auth()
    };
    config.alpn_protocols = validate_alpn(&tls.alpn)?;
    Ok(TlsConnectorWrap(
        TlsConnector::from(Arc::new(config)),
        server_name,
    ))
}

#[derive(Debug)]
struct NoCertVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for NoCertVerifier {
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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0
            .signature_verification_algorithms
            .supported_schemes()
    }
}
