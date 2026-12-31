use std::{path::Path, sync::Arc};

use anyhow::{Context, Result};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsAcceptor;

use crate::settings::{Settings, write_private};

/// One file for the certificate and key that the panel makes for itself.
fn own(path: &Path) -> std::path::PathBuf {
    path.with_extension("pem")
}

pub fn acceptor(settings: &Settings, path: &Path) -> Result<TlsAcceptor> {
    let own = own(path);
    let (cert, key) = match (&settings.cert, &settings.key) {
        (Some(cert), Some(key)) => (cert, key),
        _ => {
            if !own.exists() {
                create(&own)?;
            }
            (&own, &own)
        }
    };
    let certs = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .with_context(|| format!("cannot read the certificate {}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("cannot read the key {}", key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("certificate and key do not fit")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn create(path: &Path) -> Result<()> {
    let made = rcgen::generate_simple_self_signed(vec!["calibox-panel".to_owned()])?;
    let pem = made.cert.pem() + &made.signing_key.serialize_pem();
    write_private(path, pem.as_bytes())
}

/// SHA-256 of the panel's own certificate, as browsers show it.
pub fn fingerprint(path: &Path) -> Result<String> {
    let cert = CertificateDer::from_pem_file(own(path))?;
    let bytes: Vec<_> = Sha256::digest(&cert)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    Ok(bytes.join(":"))
}
