use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, prelude::FromDer};

/// Client TLS options matching `calibox-core` conventions.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ClientTls {
    #[serde(default, alias = "sni", alias = "server_name")]
    pub server_name: Option<String>,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(
        default,
        alias = "skip-cert-verify",
        alias = "skip_cert_verify",
        alias = "insecure"
    )]
    pub disable_cert_verify: bool,
    #[serde(default, alias = "disable_sni")]
    pub disable_sni: bool,
    #[serde(default, alias = "ca_file")]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub ca: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub pin_sha256: Option<Vec<String>>,
    #[serde(default, alias = "cert-file", alias = "client_cert_file")]
    pub client_cert_file: Option<PathBuf>,
    #[serde(default, alias = "key-file", alias = "client_key_file")]
    pub client_key_file: Option<PathBuf>,
    #[serde(default, alias = "client_cert")]
    pub client_cert: Option<Vec<String>>,
    #[serde(default, alias = "client_key")]
    pub client_key: Option<Vec<String>>,
    #[serde(default, alias = "ech_config")]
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

pub fn build_client_config(tls: &ClientTls) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let client_auth = load_optional_client_auth(tls)?;

    let skip_verify = tls.disable_cert_verify || tls.disable_sni;
    let inner_verifier: Arc<dyn ServerCertVerifier> = if skip_verify {
        Arc::new(InsecureCertVerifier(Arc::clone(&provider)))
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(path) = &tls.ca_file {
            let pem = fs::read(path)
                .with_context(|| format!("read anytls ca-file '{}'", path.display()))?;
            for cert in parse_certs_pem(&pem)? {
                roots.add(cert).context("add ca-file cert")?;
            }
        }
        if let Some(lines) = &tls.ca {
            let pem = lines.join("\n");
            for cert in parse_certs_pem(pem.as_bytes())? {
                roots.add(cert).context("add inline ca cert")?;
            }
        }
        if roots.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .context("build anytls webpki server verifier")?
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
            .context("invalid anytls ech-config base64")?;
        let ech_bytes = rustls::pki_types::EchConfigListBytes::from(decoded);
        let ech = rustls::client::EchConfig::new(ech_bytes, aws_lc_rs::hpke::ALL_SUPPORTED_SUITES)
            .context("invalid anytls ech-config")?;
        builder
            .with_ech(rustls::client::EchMode::Enable(ech))
            .context("enable anytls ech")?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .context("build rustls client protocol versions")?
    };

    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match client_auth {
        Some((certs, key)) => builder
            .with_client_auth_cert(certs, key)
            .context("set anytls client cert")?,
        None => builder.with_no_client_auth(),
    };

    if let Some(alpn) = &tls.alpn {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    if tls.disable_sni {
        cfg.enable_sni = false;
    }
    Ok(Arc::new(cfg))
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum SniPattern {
    Exact(String),
    Wildcard(String),
}

fn parse_sni_pattern(raw: &str) -> Result<SniPattern> {
    ensure!(
        !raw.is_empty() && !raw.chars().any(|c| c.is_whitespace() || c.is_control()),
        "invalid anytls TLS server name"
    );
    let normalized = raw.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = normalized.strip_prefix("*.") {
        ensure!(
            !suffix.is_empty()
                && !suffix.contains('*')
                && !suffix.starts_with('.')
                && !suffix.ends_with('.')
                && !suffix.contains(".."),
            "invalid anytls TLS wildcard server name"
        );
        Ok(SniPattern::Wildcard(suffix.to_owned()))
    } else {
        ensure!(
            !normalized.is_empty()
                && !normalized.contains('*')
                && !normalized.starts_with('.')
                && !normalized.ends_with('.')
                && !normalized.contains(".."),
            "invalid anytls TLS server name"
        );
        Ok(SniPattern::Exact(normalized))
    }
}

fn extract_cert_sni_patterns(leaf_der: &[u8]) -> Result<Vec<SniPattern>> {
    let (_, cert) =
        X509Certificate::from_der(leaf_der).context("invalid anytls leaf X.509 certificate")?;
    let mut patterns = Vec::new();
    let mut seen = HashSet::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .context("invalid anytls certificate SAN extension")?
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

pub fn build_server_config(tls: &ServerTls) -> Result<Arc<ServerConfig>> {
    ensure!(
        !tls.certs.is_empty(),
        "anytls server tls requires at least one certificate"
    );
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut default = None;
    let mut exact = HashMap::new();
    let mut wildcards = HashMap::new();

    for pair in &tls.certs {
        let certs = load_cert_source(pair.cert_file.as_deref(), pair.cert.as_deref())?;
        let key = load_key_source(pair.key_file.as_deref(), pair.key.as_deref())?;
        let certified = Arc::new(
            CertifiedKey::from_der(certs, key, &provider)
                .context("invalid anytls server certificate or private key")?,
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
        .with_safe_default_protocol_versions()
        .context("build rustls server protocol versions")?;

    let mut cfg = if tls.client_ca_file.is_some() || tls.client_ca.is_some() {
        let mut roots = RootCertStore::empty();
        if let Some(ca_file) = &tls.client_ca_file {
            let pem = fs::read(ca_file)
                .with_context(|| format!("read anytls client-ca-file '{}'", ca_file.display()))?;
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
            .context("build anytls client cert verifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver)
    } else {
        builder.with_no_client_auth().with_cert_resolver(resolver)
    };

    if let Some(alpn) = &tls.alpn {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

fn load_cert_source(
    file: Option<&Path>,
    inline: Option<&[String]>,
) -> Result<Vec<CertificateDer<'static>>> {
    match (file, inline) {
        (Some(path), None) => {
            let pem =
                fs::read(path).with_context(|| format!("read anytls cert '{}'", path.display()))?;
            parse_certs_pem(&pem)
        }
        (None, Some(lines)) => parse_certs_pem(lines.join("\n").as_bytes()),
        (Some(_), Some(_)) => bail!("anytls cert-file and cert are mutually exclusive"),
        (None, None) => bail!("anytls certificate missing cert / cert-file"),
    }
}

fn load_key_source(
    file: Option<&Path>,
    inline: Option<&[String]>,
) -> Result<PrivateKeyDer<'static>> {
    match (file, inline) {
        (Some(path), None) => {
            let pem =
                fs::read(path).with_context(|| format!("read anytls key '{}'", path.display()))?;
            parse_key_pem(&pem)
        }
        (None, Some(lines)) => parse_key_pem(lines.join("\n").as_bytes()),
        (Some(_), Some(_)) => bail!("anytls key-file and key are mutually exclusive"),
        (None, None) => bail!("anytls certificate missing key / key-file"),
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
                .with_context(|| format!("read anytls client-cert-file '{}'", path.display()))?,
        )
    } else {
        None
    };

    let key_pem = if let Some(lines) = &tls.client_key {
        Some(lines.join("\n").into_bytes())
    } else if let Some(path) = &tls.client_key_file {
        Some(
            fs::read(path)
                .with_context(|| format!("read anytls client-key-file '{}'", path.display()))?,
        )
    } else {
        None
    };

    match (cert_pem, key_pem) {
        (Some(c), Some(k)) => Ok(Some((parse_certs_pem(&c)?, parse_key_pem(&k)?))),
        (None, None) => Ok(None),
        _ => bail!("anytls client cert and key must both be provided"),
    }
}

fn parse_certs_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<_, _>>()
        .context("parse PEM certificates")?;
    if certs.is_empty() {
        bail!("no PEM certificates found");
    }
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
        if hex.len() != 64 {
            bail!(
                "invalid pin-sha256 length: expected 64 hex chars, got {}",
                hex.len()
            );
        }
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
                "anytls server certificate pin-sha256 mismatch".into(),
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
