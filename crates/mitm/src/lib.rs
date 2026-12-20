pub mod ca;
pub mod capture;
pub mod config;
pub mod matcher;
pub mod proxy;
pub mod rewrite;
pub mod store;

pub use ca::{CaInfo, CaSource, CertificateAuthority};
pub use capture::{
    CaptureFramesPage, CaptureQuery, CaptureStore, CaptureSummary, CapturedExchange, CapturedFrame,
    RewriteDiff,
};
pub use config::{CaptureConfig, MitmConfig, RewriteKindConfig, RewriteRuleConfig};
pub use matcher::HostMatcher;
pub use proxy::{
    DetectedProtocol, detect_protocol, handle_http_capture, handle_https_mitm,
    handle_passthrough_capture, needs_more_protocol_bytes, with_connection_metadata,
};
pub use rewrite::RewriteEngine;
pub use store::{
    CreateMitmRule, DynamicMitmHosts, DynamicMitmRule, MitmHostsView, MitmStore, UpdateMitmRule,
};

use anyhow::{Result, bail};
use parking_lot::RwLock;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug, Serialize)]
pub struct CaptureStatus {
    pub capture_enabled: bool,
    pub mitm_enabled: bool,
    pub ca_fingerprint: Option<String>,
    pub ca_ready: bool,
    pub ca_source: String,
    pub hosts_count: usize,
    pub rules_count: usize,
    pub captured_count: usize,
    pub max_entries: usize,
}

pub struct MitmRuntime {
    mitm_enabled: AtomicBool,
    ca: RwLock<Option<Arc<CertificateAuthority>>>,
    ca_cert_path: Option<PathBuf>,
    ca_key_path: Option<PathBuf>,
    cert_db_path: Option<PathBuf>,
    data_dir: PathBuf,
    static_mitm_cfg: MitmConfig,
    mitm_store: Option<MitmStore>,
    matcher: RwLock<Arc<HostMatcher>>,
    rewrite: RwLock<Arc<RewriteEngine>>,
    capture: Arc<CaptureStore>,
    skip_cert_verify: bool,
    max_body_size: usize,
}

impl MitmRuntime {
    pub fn new(
        mitm_cfg: &MitmConfig,
        capture_cfg: &CaptureConfig,
        data_dir: &Path,
        check: bool,
    ) -> Result<Self> {
        let mitm_store = if check {
            None
        } else {
            Some(MitmStore::open(data_dir)?)
        };

        let (matcher, rewrite) = build_compiled_mitm(mitm_cfg, mitm_store.as_ref())?;

        let capture = if check {
            Arc::new(CaptureStore::new(
                capture_cfg.enable,
                capture_cfg.max_entries,
                capture_cfg.max_body_size,
            ))
        } else {
            Arc::new(CaptureStore::open(
                capture_cfg.enable,
                capture_cfg.max_entries,
                capture_cfg.max_body_size,
                &data_dir.join("capture.db"),
            )?)
        };

        let ca = if mitm_cfg.enable && !check {
            Some(Arc::new(CertificateAuthority::load_or_generate_with_db(
                mitm_cfg.ca_cert.as_deref(),
                mitm_cfg.ca_key.as_deref(),
                mitm_cfg.cert_db.as_deref(),
                data_dir,
            )?))
        } else {
            None
        };

        Ok(Self {
            mitm_enabled: AtomicBool::new(mitm_cfg.enable),
            ca: RwLock::new(ca),
            ca_cert_path: mitm_cfg.ca_cert.clone(),
            ca_key_path: mitm_cfg.ca_key.clone(),
            cert_db_path: mitm_cfg.cert_db.clone(),
            data_dir: data_dir.to_path_buf(),
            static_mitm_cfg: mitm_cfg.clone(),
            mitm_store,
            matcher: RwLock::new(Arc::new(matcher)),
            rewrite: RwLock::new(Arc::new(rewrite)),
            capture,
            skip_cert_verify: mitm_cfg.skip_cert_verify,
            max_body_size: mitm_cfg.effective_max_body_size(),
        })
    }

    fn reload_dynamic(&self) -> Result<()> {
        let (matcher, rewrite) =
            build_compiled_mitm(&self.static_mitm_cfg, self.mitm_store.as_ref())?;
        *self.matcher.write() = Arc::new(matcher);
        *self.rewrite.write() = Arc::new(rewrite);
        Ok(())
    }

    /// Fast lock-free check: returns `false` when both MITM and capture are disabled,
    /// allowing `relay_tcp` / `open_tcp` to stay on the zero-overhead splice/direct path.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.mitm_enabled.load(Ordering::Relaxed) || self.capture.is_enabled_relaxed()
    }

    #[inline]
    pub fn is_mitm_enabled(&self) -> bool {
        self.mitm_enabled.load(Ordering::Acquire)
    }

    pub fn set_mitm_enabled(&self, enabled: bool) -> Result<()> {
        if enabled {
            // Ensure CA is ready before flipping MITM ON.
            let _ = self.ca()?;
        }
        self.mitm_enabled.store(enabled, Ordering::Release);
        Ok(())
    }

    pub fn should_intercept(&self, host: &str) -> bool {
        self.is_mitm_enabled() && self.matcher.read().matches(host)
    }

    pub fn should_capture_http(&self) -> bool {
        self.capture.is_enabled() || (self.is_mitm_enabled() && self.rewrite.read().has_rules())
    }

    pub fn has_rewrites(&self) -> bool {
        self.rewrite.read().has_rules()
    }

    pub fn skip_cert_verify(&self) -> bool {
        self.skip_cert_verify
    }

    pub fn max_body_size(&self) -> usize {
        self.max_body_size
    }

    pub fn rewrite(&self) -> Arc<RewriteEngine> {
        Arc::clone(&self.rewrite.read())
    }

    pub fn capture(&self) -> &CaptureStore {
        &self.capture
    }

    pub fn ca(&self) -> Result<Arc<CertificateAuthority>> {
        if let Some(existing) = self.ca.read().clone() {
            return Ok(existing);
        }
        let mut guard = self.ca.write();
        if let Some(existing) = guard.clone() {
            return Ok(existing);
        }
        let loaded = Arc::new(CertificateAuthority::load_or_generate_with_db(
            self.ca_cert_path.as_deref(),
            self.ca_key_path.as_deref(),
            self.cert_db_path.as_deref(),
            &self.data_dir,
        )?);
        *guard = Some(loaded.clone());
        Ok(loaded)
    }

    pub fn ca_info(&self) -> CaInfo {
        if let Some(ca) = self.ca.read().as_ref() {
            return ca.info();
        }
        let source = if self.ca_cert_path.is_some() && self.ca_key_path.is_some() {
            CaSource::File
        } else {
            CaSource::CertDb
        };
        CaInfo {
            source: source.as_str().to_owned(),
            common_name: "Calibox Local MITM CA".to_owned(),
            fingerprint: None,
            not_before: None,
            not_after: None,
            ready: false,
        }
    }

    pub fn regenerate_ca(&self) -> Result<CaInfo> {
        if self.ca_cert_path.is_some() && self.ca_key_path.is_some() {
            bail!(
                "cannot regenerate CA when explicit mitm.ca-cert and mitm.ca-key files are configured"
            );
        }
        let mut guard = self.ca.write();
        if let Some(existing) = guard.as_ref() {
            existing.clear_cache();
        }
        let fresh = Arc::new(CertificateAuthority::regenerate_in_db(
            self.cert_db_path.as_deref(),
            &self.data_dir,
        )?);
        let info = fresh.info();
        *guard = Some(fresh);
        Ok(info)
    }

    pub fn get_hosts(&self) -> Result<MitmHostsView> {
        let dynamic = match &self.mitm_store {
            Some(store) => store.load_hosts()?,
            None => DynamicMitmHosts::default(),
        };
        let mut static_hosts = self.static_mitm_cfg.hosts.clone();
        if let Ok(static_rw) = RewriteEngine::from_config(&self.static_mitm_cfg) {
            for h in static_rw.mitm_hosts() {
                if !static_hosts.contains(h) {
                    static_hosts.push(h.clone());
                }
            }
        }
        Ok(MitmHostsView {
            hosts: dynamic.hosts,
            excluded_hosts: dynamic.excluded_hosts,
            static_hosts,
            static_excluded_hosts: self.static_mitm_cfg.excluded_hosts.clone(),
        })
    }

    pub fn set_dynamic_hosts(&self, hosts: DynamicMitmHosts) -> Result<MitmHostsView> {
        let Some(store) = &self.mitm_store else {
            bail!("MITM store is unavailable in check mode");
        };
        // Validate merged matcher before persisting.
        let mut all_hosts = self.static_mitm_cfg.hosts.clone();
        all_hosts.extend(hosts.hosts.iter().cloned());
        let mut all_excluded = self.static_mitm_cfg.excluded_hosts.clone();
        all_excluded.extend(hosts.excluded_hosts.iter().cloned());
        HostMatcher::new(&all_hosts, &all_excluded)?;

        store.replace_hosts(&hosts)?;
        self.reload_dynamic()?;
        self.get_hosts()
    }

    pub fn list_rules(&self) -> Result<Vec<DynamicMitmRule>> {
        match &self.mitm_store {
            Some(store) => store.list_rules(),
            None => Ok(Vec::new()),
        }
    }

    pub fn create_rule(&self, req: CreateMitmRule) -> Result<DynamicMitmRule> {
        let Some(store) = &self.mitm_store else {
            bail!("MITM store is unavailable in check mode");
        };
        let created = store.create_rule(&req)?;
        self.reload_dynamic()?;
        Ok(created)
    }

    pub fn update_rule(&self, id: i64, req: UpdateMitmRule) -> Result<Option<DynamicMitmRule>> {
        let Some(store) = &self.mitm_store else {
            bail!("MITM store is unavailable in check mode");
        };
        let updated = store.update_rule(id, &req)?;
        if updated.is_some() {
            self.reload_dynamic()?;
        }
        Ok(updated)
    }

    pub fn delete_rule(&self, id: i64) -> Result<bool> {
        let Some(store) = &self.mitm_store else {
            bail!("MITM store is unavailable in check mode");
        };
        let deleted = store.delete_rule(id)?;
        if deleted {
            self.reload_dynamic()?;
        }
        Ok(deleted)
    }

    pub fn status(&self) -> CaptureStatus {
        let ca_info = self.ca_info();
        CaptureStatus {
            capture_enabled: self.capture.is_enabled(),
            mitm_enabled: self.is_mitm_enabled(),
            ca_fingerprint: ca_info.fingerprint,
            ca_ready: ca_info.ready,
            ca_source: ca_info.source,
            hosts_count: self.matcher.read().hosts_count(),
            rules_count: self.rewrite.read().rules_count(),
            captured_count: self.capture.len(),
            max_entries: self.capture.max_entries(),
        }
    }
}

fn build_compiled_mitm(
    mitm_cfg: &MitmConfig,
    store: Option<&MitmStore>,
) -> Result<(HostMatcher, RewriteEngine)> {
    let mut rewrite = RewriteEngine::from_config(mitm_cfg)?;
    let mut all_hosts = mitm_cfg.hosts.clone();
    let mut all_excluded = mitm_cfg.excluded_hosts.clone();

    if let Some(store) = store {
        let dyn_hosts = store.load_hosts()?;
        all_hosts.extend(dyn_hosts.hosts);
        all_excluded.extend(dyn_hosts.excluded_hosts);

        for rule in store.list_rules()? {
            if rule.enabled {
                rule.apply_to(&mut rewrite)?;
            }
        }
    }

    if !rewrite.mitm_hosts().is_empty() {
        all_hosts.extend_from_slice(rewrite.mitm_hosts());
    }
    let matcher = HostMatcher::new(&all_hosts, &all_excluded)?;
    Ok((matcher, rewrite))
}
