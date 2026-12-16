use crate::{ClientTls, ServerTls};
use anyhow::{Context, Result, ensure};
use calibox_transport::Stream;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{ClientConfig, RootCertStore, ServerConfig, crypto::aws_lc_rs},
};

pub fn acceptor(tls: ServerTls) -> Result<TlsAcceptor> {
    let certs = CertificateDer::pem_file_iter(tls.cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(tls.key)?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub struct Client {
    connector: TlsConnector,
    name: ServerName<'static>,
}

impl Client {
    pub fn new(server: &str, tls: Option<&ClientTls>) -> Result<Self> {
        let name = tls.and_then(|t| t.server_name.as_deref()).unwrap_or(server);
        let name =
            ServerName::try_from(name.to_owned()).context("invalid proxy TLS server name")?;
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = tls.and_then(|t| t.ca_file.as_ref()) {
            let certs = CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
            ensure!(!certs.is_empty(), "empty CA file");
            for cert in certs {
                roots.add(cert)?;
            }
        }
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            name,
        })
    }

    pub async fn connect(&self, socket: TcpStream) -> Result<Stream> {
        Ok(Box::new(
            self.connector.connect(self.name.clone(), socket).await?,
        ))
    }
}
