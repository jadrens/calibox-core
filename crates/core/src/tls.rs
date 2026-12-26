use std::path::PathBuf;

use serde::Deserialize;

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
