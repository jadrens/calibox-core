pub mod ca;
pub mod capture;
pub mod config;
pub mod matcher;
pub mod proxy;
pub mod rewrite;
pub mod store;

pub use ca::{CaInfo, CaSource, CertificateAuthority};
pub use capture::{
    CaptureLimits, CapturePersistStats, CaptureQuery, CaptureStore, CaptureSummary,
    CapturedConnection, CapturedExchange, CapturedFrame, ClientEnd, ConnectionGuard, End,
    PacketCapture, RewriteDiff, Side, Watched, in_connection,
};
pub use config::{CaptureConfig, MitmConfig, RewriteKindConfig, RewriteRuleConfig};
pub use matcher::HostMatcher;
pub use proxy::{
    DetectedProtocol, detect_protocol, handle_http_capture, handle_https_mitm,
    handle_passthrough_capture, needs_more_protocol_bytes,
};
pub use rewrite::RewriteEngine;
pub use store::{
    CreateMitmRule, DynamicMitmHosts, DynamicMitmRule, MitmHostsView, MitmStore, UpdateMitmRule,
};

#[doc(hidden)]
pub mod fuzz {
    pub use crate::proxy::fuzz_wire;
}

use anyhow::{Result, bail};
use parking_lot::{Mutex, RwLock};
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
    /// Bytes of content that are kept.
    pub captured_size: u64,
    pub max_connection_size: u64,
    pub max_size: u64,
    /// Records whose content is missing.
    pub persist: CapturePersistStats,
}

pub struct MitmRuntime {
    mitm_enabled: AtomicBool,
    ca: RwLock<Option<Arc<CertificateAuthority>>>,
    ca_cert_path: Option<PathBuf>,
    ca_key_path: Option<PathBuf>,
    cert_db_path: Option<PathBuf>,
    data_dir: PathBuf,
    static_mitm_cfg: MitmConfig,
    mitm_store: Option<Arc<MitmStore>>,
    /// Serializes "persist + swap compiled rules" so that the in-memory
    /// rule set always matches the last committed transaction.
    reload_lock: Mutex<()>,
    matcher: RwLock<Arc<HostMatcher>>,
    rewrite: RwLock<Arc<RewriteEngine>>,
    capture: Arc<CaptureStore>,
    skip_cert_verify: bool,
    max_body_size: usize,
}

impl MitmRuntime {
    /// `previous` is the runtime before a reload. Data that is not persisted is taken from it.
    pub fn new(
        mitm_cfg: &MitmConfig,
        capture_cfg: &CaptureConfig,
        data_dir: &Path,
        check: bool,
        previous: Option<&Self>,
    ) -> Result<Self> {
        // mitm.db only holds optional dynamic hosts/rules: a broken file
        // must not keep the proxy from starting.
        let mitm_store = if check {
            None
        } else if mitm_cfg.persist {
            match MitmStore::open(data_dir) {
                Ok(store) => Some(Arc::new(store)),
                Err(error) => {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "mitm.db is unavailable; dynamic MITM hosts and rules are disabled"
                    );
                    None
                }
            }
        } else {
            match previous
                .and_then(|prev| prev.mitm_store.as_ref())
                .filter(|store| store.is_in_memory())
            {
                Some(store) => Some(Arc::clone(store)),
                None => Some(Arc::new(MitmStore::open_in_memory()?)),
            }
        };

        let (matcher, rewrite) = Self::compile_from_store(mitm_cfg, mitm_store.as_deref())?;

        let memory_capture =
            || CaptureStore::in_memory(capture_cfg.enable, CaptureLimits::from(capture_cfg));
        let capture = Arc::new(if check {
            memory_capture()?
        } else {
            let previous = previous.map(|prev| prev.capture.as_ref());
            match CaptureStore::open(capture_cfg, data_dir, previous) {
                Ok(store) => store,
                Err(error) => {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "captured traffic cannot be saved, so only a little is kept in memory"
                    );
                    memory_capture()?
                }
            }
        });

        let ca = if mitm_cfg.enable && !check {
            match CertificateAuthority::load_or_generate_with_db(
                mitm_cfg.ca_cert.as_deref(),
                mitm_cfg.ca_key.as_deref(),
                mitm_cfg.cert_db.as_deref(),
                data_dir,
            ) {
                Ok(ca) => Some(Arc::new(ca)),
                // A mistake in the configuration.
                Err(error) if mitm_cfg.ca_cert.is_some() || mitm_cfg.ca_key.is_some() => {
                    return Err(error);
                }
                Err(error) => {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "cert.db is unavailable; MITM is off, so HTTPS is neither decrypted nor rewritten"
                    );
                    None
                }
            }
        } else {
            None
        };

        Ok(Self {
            mitm_enabled: AtomicBool::new(mitm_cfg.enable && (check || ca.is_some())),
            ca: RwLock::new(ca),
            ca_cert_path: mitm_cfg.ca_cert.clone(),
            ca_key_path: mitm_cfg.ca_key.clone(),
            cert_db_path: mitm_cfg.cert_db.clone(),
            data_dir: data_dir.to_path_buf(),
            static_mitm_cfg: mitm_cfg.clone(),
            mitm_store,
            reload_lock: Mutex::new(()),
            matcher: RwLock::new(Arc::new(matcher)),
            rewrite: RwLock::new(Arc::new(rewrite)),
            capture,
            skip_cert_verify: mitm_cfg.skip_cert_verify,
            max_body_size: mitm_cfg.effective_max_body_size(),
        })
    }

    /// Startup path: unreadable dynamic data is skipped instead of failing.
    fn compile_from_store(
        mitm_cfg: &MitmConfig,
        store: Option<&MitmStore>,
    ) -> Result<(HostMatcher, RewriteEngine)> {
        let (hosts, rules) = match store {
            Some(store) => (
                store.load_hosts().unwrap_or_else(|error| {
                    tracing::warn!(error = %format!("{error:#}"), "failed to load dynamic MITM hosts; ignoring them");
                    DynamicMitmHosts::default()
                }),
                store.list_rules().unwrap_or_else(|error| {
                    tracing::warn!(error = %format!("{error:#}"), "failed to load dynamic MITM rules; ignoring them");
                    Vec::new()
                }),
            ),
            None => (DynamicMitmHosts::default(), Vec::new()),
        };
        build_compiled_mitm(mitm_cfg, &hosts, &rules, false)
    }

    fn install(&self, (matcher, rewrite): (HostMatcher, RewriteEngine)) {
        *self.matcher.write() = Arc::new(matcher);
        *self.rewrite.write() = Arc::new(rewrite);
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

    pub fn capture(&self) -> &Arc<CaptureStore> {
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
            bail!("MITM store is unavailable (check mode, or mitm.db could not be opened)");
        };
        // Validate merged matcher before persisting.
        let mut all_hosts = self.static_mitm_cfg.hosts.clone();
        all_hosts.extend(hosts.hosts.iter().cloned());
        let mut all_excluded = self.static_mitm_cfg.excluded_hosts.clone();
        all_excluded.extend(hosts.excluded_hosts.iter().cloned());
        HostMatcher::new(&all_hosts, &all_excluded)?;

        // Compile the merged result inside the transaction: a failure rolls
        // the change back, so storage and runtime never disagree.
        let _guard = self.reload_lock.lock();
        let compiled = store.replace_hosts_checked(&hosts, |hosts, rules| {
            build_compiled_mitm(&self.static_mitm_cfg, hosts, rules, true)
        })?;
        self.install(compiled);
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
            bail!("MITM store is unavailable (check mode, or mitm.db could not be opened)");
        };
        let _guard = self.reload_lock.lock();
        let (created, compiled) = store.create_rule_checked(&req, |hosts, rules| {
            build_compiled_mitm(&self.static_mitm_cfg, hosts, rules, false)
        })?;
        self.install(compiled);
        Ok(created)
    }

    pub fn update_rule(&self, id: i64, req: UpdateMitmRule) -> Result<Option<DynamicMitmRule>> {
        let Some(store) = &self.mitm_store else {
            bail!("MITM store is unavailable (check mode, or mitm.db could not be opened)");
        };
        let _guard = self.reload_lock.lock();
        let Some((updated, compiled)) = store.update_rule_checked(id, &req, |hosts, rules| {
            build_compiled_mitm(&self.static_mitm_cfg, hosts, rules, false)
        })?
        else {
            return Ok(None);
        };
        self.install(compiled);
        Ok(Some(updated))
    }

    pub fn delete_rule(&self, id: i64) -> Result<bool> {
        let Some(store) = &self.mitm_store else {
            bail!("MITM store is unavailable (check mode, or mitm.db could not be opened)");
        };
        let _guard = self.reload_lock.lock();
        let Some(compiled) = store.delete_rule_checked(id, |hosts, rules| {
            build_compiled_mitm(&self.static_mitm_cfg, hosts, rules, false)
        })?
        else {
            return Ok(false);
        };
        self.install(compiled);
        Ok(true)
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
            max_entries: self.capture.limits().entries,
            captured_size: self.capture.size(),
            max_connection_size: self.capture.limits().connection,
            max_size: self.capture.limits().total,
            persist: self.capture.persist_stats(),
        }
    }
}

/// Compiles static config plus dynamic hosts/rules. Dynamic rules that no
/// longer parse are skipped with a warning so one bad row cannot disable the
/// rest. `strict_hosts` rejects invalid dynamic hosts (host API writes); otherwise
/// they are dropped and the static configuration is used alone (startup and rule edits).
fn build_compiled_mitm(
    mitm_cfg: &MitmConfig,
    dyn_hosts: &DynamicMitmHosts,
    rules: &[DynamicMitmRule],
    strict_hosts: bool,
) -> Result<(HostMatcher, RewriteEngine)> {
    let mut rewrite = RewriteEngine::from_config(mitm_cfg)?;
    for rule in rules.iter().filter(|rule| rule.enabled) {
        // Apply to a scratch copy first so a failing rule leaves no partial state.
        let mut candidate = rewrite.clone();
        match rule.apply_to(&mut candidate) {
            Ok(()) => rewrite = candidate,
            Err(error) => tracing::warn!(
                id = rule.id,
                name = %rule.name,
                error = %format!("{error:#}"),
                "skipping invalid dynamic MITM rule"
            ),
        }
    }

    let with_static = |extra_hosts: &[String], extra_excluded: &[String]| {
        let mut all_hosts = mitm_cfg.hosts.clone();
        all_hosts.extend_from_slice(extra_hosts);
        all_hosts.extend_from_slice(rewrite.mitm_hosts());
        let mut all_excluded = mitm_cfg.excluded_hosts.clone();
        all_excluded.extend_from_slice(extra_excluded);
        HostMatcher::new(&all_hosts, &all_excluded)
    };
    let matcher = match with_static(&dyn_hosts.hosts, &dyn_hosts.excluded_hosts) {
        Ok(matcher) => matcher,
        Err(error) if strict_hosts => return Err(error),
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "ignoring invalid dynamic MITM hosts");
            with_static(&[], &[])?
        }
    };
    Ok((matcher, rewrite))
}
