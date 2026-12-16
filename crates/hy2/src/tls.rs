use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    version::TLS13,
};

use crate::{Inbound, Proxy};

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    ensure!(!certs.is_empty(), "empty HY2 certificate file");
    Ok(certs)
}

pub fn server(config: &Inbound) -> Result<quinn::ServerConfig> {
    let (certs, key) = match (&config.cert, &config.key, &config.tls) {
        (Some(cert), Some(key), None) => (certificates(cert)?, PrivateKeyDer::from_pem_file(key)?),
        (None, None, Some(tls)) if tls.certificates.len() == 1 => {
            let pair = &tls.certificates[0];
            let certs = match (&pair.certificate_file, &pair.certificate) {
                (Some(path), None) => certificates(path)?,
                (None, Some(lines)) => CertificateDer::pem_slice_iter(lines.join("\n").as_bytes())
                    .collect::<Result<Vec<_>, _>>()?,
                _ => anyhow::bail!("expected one HY2 certificate source"),
            };
            let key = match (&pair.key_file, &pair.key) {
                (Some(path), None) => PrivateKeyDer::from_pem_file(path)?,
                (None, Some(lines)) => PrivateKeyDer::from_pem_slice(lines.join("\n").as_bytes())?,
                _ => anyhow::bail!("expected one HY2 key source"),
            };
            (certs, key)
        }
        _ => anyhow::bail!("expected one HY2 certificate pair"),
    };
    let mut tls =
        rustls::ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if config.enable_zero_rtt {
        // Uses rustls's default stateless Ticketer without single-use anti-replay tracking,
        // matching Xray's 0-RTT baseline.
        tls.max_early_data_size = u32::MAX;
    }
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server.transport_config(config.quic.transport(
        false,
        config.enable_zero_rtt,
        config.obfs.is_some(),
    )?);
    Ok(server)
}

pub fn client(config: &Proxy) -> Result<quinn::ClientConfig> {
    ServerName::try_from(config.sni.as_ref().unwrap_or(&config.server).as_str())
        .context("invalid HY2 TLS server name")?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let pin = config.pin_sha256.as_deref().map(pin).transpose()?;
    let verifier: Arc<dyn ServerCertVerifier> = if config.skip_cert_verify {
        ensure!(
            config.ca.is_none(),
            "HY2 ca has no effect with skip-cert-verify"
        );
        Arc::new(Unverified(provider.clone()))
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(path) = &config.ca {
            for cert in certificates(path).context("reading HY2 CA bundle")? {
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
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = config.enable_zero_rtt;
    let chrome = config.quic.chrome(config.enable_zero_rtt);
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
            quinn_proto::RandomConnectionIdGenerator::new(crate::chrome::INITIAL_CONNECTION_ID_LEN)
                .generate_cid()
        }));
    }
    client.transport_config(config.quic.transport(
        true,
        config.enable_zero_rtt,
        config.obfs.is_some(),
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

/// `skip-cert-verify`: accepts any certificate chain and name. The handshake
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
