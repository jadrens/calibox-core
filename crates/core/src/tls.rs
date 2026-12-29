use std::path::PathBuf;

use anyhow::{Result, ensure};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ServerTls {
    pub certs: Vec<Certificate>,
    pub alpn: Option<Vec<String>>,
    pub client_ca_file: Option<PathBuf>,
    pub client_ca: Option<Vec<String>>,
}

impl ServerTls {
    pub fn check_client_ca(&self) -> Result<()> {
        ensure!(
            self.client_ca_file.is_none() || self.client_ca.is_none(),
            "client-ca-file and client-ca are mutually exclusive"
        );
        Ok(())
    }
}

/// Rejects client settings of which one would silently override the other.
pub fn check_ca(ca_file: bool, ca: bool, disable_cert_verify: bool) -> Result<()> {
    ensure!(
        !disable_cert_verify || !(ca_file || ca),
        "ca-file and ca cannot be combined with disable-cert-verify"
    );
    ensure!(!(ca_file && ca), "ca-file and ca are mutually exclusive");
    Ok(())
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
