use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_BODY_SIZE: usize = 4 * 1024 * 1024;
pub const MAX_MITM_BODY_SIZE: usize = 64 * 1024 * 1024;
pub const DEFAULT_CAPTURE_MAX_ENTRIES: usize = 2000;
pub const MAX_CAPTURE_ENTRIES: usize = 10_000;
pub const DEFAULT_CAPTURE_MAX_BODY_SIZE: usize = 64 * 1024;
pub const MAX_CAPTURE_BODY_SIZE: usize = 4 * 1024 * 1024;
pub const DEFAULT_CAPTURE_MAX_CONNECTION_SIZE: u64 = 1024 * 1024;
pub const DEFAULT_CAPTURE_MAX_SIZE: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RewriteKindConfig {
    Url,
    RequestHeader,
    ResponseHeader,
    RequestBody,
    ResponseBody,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RewriteRuleConfig {
    pub name: Option<String>,
    pub kind: RewriteKindConfig,
    pub pattern: String,
    pub action: String,
    pub target: Option<String>,
    pub value: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct MitmConfig {
    pub enable: bool,
    /// Whether hosts and rules added through the API are saved to `mitm.db`.
    pub persist: bool,
    pub ca_cert: Option<PathBuf>,
    pub ca_key: Option<PathBuf>,
    pub cert_db: Option<PathBuf>,
    pub hosts: Vec<String>,
    pub excluded_hosts: Vec<String>,
    #[serde(rename = "disable-cert-verify")]
    pub skip_cert_verify: bool,
    pub max_body_size: Option<usize>,
    pub rewrites: Vec<RewriteRuleConfig>,
    pub rewrite_rules: Vec<String>,
    pub module_files: Vec<PathBuf>,
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enable: false,
            persist: true,
            ca_cert: None,
            ca_key: None,
            cert_db: None,
            hosts: Vec::new(),
            excluded_hosts: Vec::new(),
            skip_cert_verify: false,
            max_body_size: None,
            rewrites: Vec::new(),
            rewrite_rules: Vec::new(),
            module_files: Vec::new(),
        }
    }
}

fn is_blank_path(p: &Path) -> bool {
    p.as_os_str().is_empty() || p.to_string_lossy().trim().is_empty()
}

impl MitmConfig {
    pub fn effective_max_body_size(&self) -> usize {
        self.max_body_size
            .unwrap_or(DEFAULT_MAX_BODY_SIZE)
            .clamp(1, MAX_MITM_BODY_SIZE)
    }

    pub fn resolve_paths(&mut self, base: &Path) {
        if let Some(p) = &mut self.ca_cert
            && !is_blank_path(p)
        {
            *p = base.join(&*p);
        }
        if let Some(p) = &mut self.ca_key
            && !is_blank_path(p)
        {
            *p = base.join(&*p);
        }
        if let Some(p) = &mut self.cert_db
            && !is_blank_path(p)
        {
            *p = base.join(&*p);
        }
        for path in &mut self.module_files {
            if !is_blank_path(path) {
                *path = base.join(&*path);
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.ca_cert.is_some() == self.ca_key.is_some(),
            "mitm.ca-cert and mitm.ca-key must be specified together"
        );
        if let Some(cert) = &self.ca_cert {
            ensure!(!is_blank_path(cert), "mitm.ca-cert cannot be empty");
        }
        if let Some(key) = &self.ca_key {
            ensure!(!is_blank_path(key), "mitm.ca-key cannot be empty");
        }
        if let Some(db) = &self.cert_db {
            ensure!(!is_blank_path(db), "mitm.cert-db cannot be empty");
        }
        if let Some(max_body) = self.max_body_size {
            ensure!(max_body > 0, "mitm.max-body-size must be greater than 0");
            ensure!(
                max_body <= MAX_MITM_BODY_SIZE,
                "mitm.max-body-size cannot exceed {MAX_MITM_BODY_SIZE} bytes"
            );
        }
        for path in &self.module_files {
            ensure!(
                !is_blank_path(path),
                "mitm.module-files entries cannot be empty"
            );
        }
        crate::matcher::HostMatcher::new(&self.hosts, &self.excluded_hosts)?;
        let rewrite = crate::rewrite::RewriteEngine::from_config(self)?;
        if !rewrite.mitm_hosts().is_empty() {
            let mut merged_hosts = self.hosts.clone();
            merged_hosts.extend_from_slice(rewrite.mitm_hosts());
            crate::matcher::HostMatcher::new(&merged_hosts, &self.excluded_hosts)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct CaptureConfig {
    pub enable: bool,
    /// Whether records are saved to `capture.db`.
    pub persist: bool,
    pub max_entries: usize,
    pub max_body_size: usize,
    /// Bytes of content of each connection. 0 only keeps what the list shows.
    pub max_connection_size: u64,
    /// Bytes of content of all records.
    pub max_size: u64,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enable: false,
            persist: true,
            max_entries: DEFAULT_CAPTURE_MAX_ENTRIES,
            max_body_size: DEFAULT_CAPTURE_MAX_BODY_SIZE,
            max_connection_size: DEFAULT_CAPTURE_MAX_CONNECTION_SIZE,
            max_size: DEFAULT_CAPTURE_MAX_SIZE,
        }
    }
}

impl CaptureConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_entries > 0,
            "capture.max-entries must be greater than 0"
        );
        ensure!(
            self.max_entries <= MAX_CAPTURE_ENTRIES,
            "capture.max-entries cannot exceed {MAX_CAPTURE_ENTRIES}"
        );
        ensure!(
            self.max_body_size <= MAX_CAPTURE_BODY_SIZE,
            "capture.max-body-size cannot exceed {MAX_CAPTURE_BODY_SIZE} bytes"
        );
        ensure!(self.max_size > 0, "capture.max-size must be greater than 0");
        ensure!(
            self.max_connection_size <= self.max_size,
            "capture.max-connection-size cannot exceed capture.max-size ({} bytes)",
            self.max_size
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_enforces_bounds_and_blank_paths() {
        let bad_entries = CaptureConfig {
            max_entries: MAX_CAPTURE_ENTRIES + 1,
            ..Default::default()
        };
        assert!(bad_entries.validate().is_err());

        let bad_capture_body = CaptureConfig {
            max_body_size: MAX_CAPTURE_BODY_SIZE + 1,
            ..Default::default()
        };
        assert!(bad_capture_body.validate().is_err());

        let bad_connection = CaptureConfig {
            max_connection_size: 2,
            max_size: 1,
            ..Default::default()
        };
        assert!(bad_connection.validate().is_err());

        let bad_mitm_body = MitmConfig {
            max_body_size: Some(MAX_MITM_BODY_SIZE + 1),
            ..Default::default()
        };
        assert!(bad_mitm_body.validate().is_err());

        let mut blank_cert = MitmConfig {
            ca_cert: Some(PathBuf::from("   ")),
            ca_key: Some(PathBuf::from("key.pem")),
            ..Default::default()
        };
        blank_cert.resolve_paths(Path::new("/tmp"));
        assert!(blank_cert.validate().is_err());

        let mut blank_mod = MitmConfig {
            module_files: vec![PathBuf::from("   ")],
            ..Default::default()
        };
        blank_mod.resolve_paths(Path::new("/tmp"));
        assert!(blank_mod.validate().is_err());
    }

    #[test]
    fn module_mitm_hosts_validated_and_loaded_into_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let good_mod = dir.path().join("good.sgmodule");
        std::fs::write(
            &good_mod,
            "[MITM]\nhostname = %APPEND% api.module.test, -blocked.module.test\n",
        )
        .unwrap();
        let cfg = MitmConfig {
            enable: true,
            module_files: vec![good_mod],
            ..Default::default()
        };
        cfg.validate().unwrap();
        let rt = crate::MitmRuntime::new(&cfg, &CaptureConfig::default(), dir.path(), true, None)
            .unwrap();
        assert!(rt.should_intercept("api.module.test"));
        assert!(!rt.should_intercept("blocked.module.test"));

        let bad_mod = dir.path().join("bad.sgmodule");
        std::fs::write(&bad_mod, "[MITM]\nhostname = %APPEND% bad*.host.test\n").unwrap();
        let bad_cfg = MitmConfig {
            module_files: vec![bad_mod],
            ..Default::default()
        };
        assert!(bad_cfg.validate().is_err());
    }
}
