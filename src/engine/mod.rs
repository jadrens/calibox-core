mod build;
mod control;
mod dispatch;
mod dns_route;
mod icmp;
mod relay;
#[cfg(test)]
mod tests;

use crate::accounting::Account;
use crate::{platform::Platform, stats::Stats};
use anyhow::{Context as _, Result, ensure};
use calibox_config::{Config, FindMode, LogLevel, Mode, ModeSwitchBehavior};
use calibox_dns::Resolver;
use calibox_group::Groups;
use calibox_route::Router;
use calibox_transport::{Flow, Handler, Host};
use calibox_webapi::ControlError;
pub(crate) use dispatch::{Answer, Detection, remote_detection};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

type Bindings = HashMap<String, Vec<Option<Arc<Account>>>>;

#[derive(Clone, Copy)]
struct Routing {
    mode: Mode,
    mode_switch_behavior: ModeSwitchBehavior,
    log_level: LogLevel,
    process: FindMode,
    sniffing: bool,
    unified_delay: bool,
}

impl Routing {
    #[inline]
    fn pack(self) -> u32 {
        let mode = match self.mode {
            Mode::Rule => 0u32,
            Mode::Global => 1,
            Mode::Direct => 2,
        };
        let log_level = match self.log_level {
            LogLevel::Debug => 0u32,
            LogLevel::Info => 1,
            LogLevel::Warning => 2,
            LogLevel::Error => 3,
            LogLevel::Silent => 4,
        };
        let process = match self.process {
            FindMode::OnDemand => 0u32,
            FindMode::Always => 1,
            FindMode::Off => 2,
        };
        mode | (log_level << 2)
            | (process << 5)
            | (u32::from(self.sniffing) << 7)
            | (u32::from(self.unified_delay) << 8)
            | (u32::from(self.mode_switch_behavior == ModeSwitchBehavior::KeepConn) << 9)
    }

    #[inline]
    fn unpack(bits: u32) -> Self {
        let mode = match bits & 0b11 {
            1 => Mode::Global,
            2 => Mode::Direct,
            _ => Mode::Rule,
        };
        let log_level = match (bits >> 2) & 0b111 {
            0 => LogLevel::Debug,
            2 => LogLevel::Warning,
            3 => LogLevel::Error,
            4 => LogLevel::Silent,
            _ => LogLevel::Info,
        };
        let process = match (bits >> 5) & 0b11 {
            1 => FindMode::Always,
            2 => FindMode::Off,
            _ => FindMode::OnDemand,
        };
        let mode_switch_behavior = if ((bits >> 9) & 1) != 0 {
            ModeSwitchBehavior::KeepConn
        } else {
            ModeSwitchBehavior::ResetConn
        };
        Self {
            mode,
            mode_switch_behavior,
            log_level,
            process,
            sniffing: ((bits >> 7) & 1) != 0,
            unified_delay: ((bits >> 8) & 1) != 0,
        }
    }
}

/// Lock-free atomic snapshot of runtime routing flags (`mode`, `mode_switch_behavior`,
/// `log_level`, `process`, `sniffing`, `unified_delay`). Eliminates per-connection `RwLock`
/// read contention on hot TCP/UDP paths when sniffing/capture/MITM are disabled.
struct AtomicRouting(AtomicU32);

impl AtomicRouting {
    fn new(routing: Routing) -> Self {
        Self(AtomicU32::new(routing.pack()))
    }

    #[inline]
    fn load(&self) -> Routing {
        Routing::unpack(self.0.load(Ordering::Relaxed))
    }

    #[inline]
    fn store(&self, routing: Routing) {
        self.0.store(routing.pack(), Ordering::Release);
    }
}

impl PreSniff {
    /// Whether the client got the address from the built-in DNS for a known domain.
    pub(crate) fn is_mapped(&self) -> bool {
        self.is_fake_ip || self.mapped_domain.is_some()
    }

    /// What the sniffer matches `force-domain` and `skip-domain` against.
    pub(crate) fn known_host(&self) -> Cow<'_, str> {
        self.mapped_domain
            .as_deref()
            .map_or_else(|| self.restored_host.text(), Cow::Borrowed)
    }
}

pub(crate) struct PreSniff {
    pub(crate) original: Option<std::net::SocketAddr>,
    pub(crate) restored_host: Host,
    pub(crate) is_fake_ip: bool,
    pub(crate) unmapped_fake_ip: bool,
    /// The domain the client got this real address for. Only rules use it; the
    /// connection goes to the address.
    pub(crate) mapped_domain: Option<String>,
}

#[derive(Clone)]
struct UserIdentity {
    name: Arc<str>,
    id: Option<Arc<str>>,
}

pub(crate) type Levels = HashMap<String, calibox_config::Level>;

#[derive(Clone)]
pub(crate) struct Dispatcher {
    /// The resolver only has a weak reference to it.
    _dns_route: Arc<dns_route::DnsRoute>,
    platform: Arc<dyn Platform>,
    dns: Resolver,
    router: Arc<Router>,
    find: calibox_config::RoutePerfConfig,
    groups: Arc<Groups>,
    nodes: Arc<HashMap<String, Arc<dyn Handler>>>,
    direct_nodes: Arc<HashSet<String>>,
    /// Outbounds that take packets as they are.
    packet_paths: Arc<HashMap<String, calibox_transport::Path>>,
    direct_udp_transform_nodes: Arc<HashSet<String>>,
    direct_binds: Arc<HashMap<String, calibox_transport::net::BindOptions>>,
    reject_nodes: Arc<HashSet<String>>,
    /// What the outbounds can carry.
    levels: Arc<Levels>,
    /// `None` when QoS is off: connections then see one untaken branch and nothing else.
    qos: Option<Arc<calibox_qos::Qos>>,
    inbound_users: Arc<HashMap<String, Vec<Option<UserIdentity>>>>,
    /// The users that outbounds reference.
    outbound_users: Arc<HashMap<String, Arc<Account>>>,
    tproxy_inbounds: Arc<HashSet<String>>,
    stats: Arc<Stats>,
    dialers: Arc<crate::dialer::Dialers>,
    switches: crate::switch::SwitchRegistry,
    routing: Arc<AtomicRouting>,
    mode_cancel: Arc<parking_lot::RwLock<calibox_transport::CancellationToken>>,
    pipeline: Arc<crate::pipeline::CompiledPipeline>,
    pub(crate) sniffer: Arc<calibox_sniffer::Sniffer>,
    relay_buffer_size: usize,
    pub(crate) capture: Option<Arc<crate::capture::Capture>>,
}

impl Dispatcher {
    pub(crate) fn flow_close_token(&self) -> calibox_transport::CancellationToken {
        self.mode_cancel.read().child_token()
    }
}

/// Compiles the rules of `dns.fake-ip-filter` and `dns.dns-filter`.
fn dns_rules(
    data_dir: &std::path::Path,
    perf: calibox_route::RoutePerf,
) -> impl Fn(calibox_dns::RuleScope, &[String]) -> Result<calibox_dns::RuleMatcher> + '_ {
    move |scope, rules| {
        let domain_only = scope == calibox_dns::RuleScope::Domain;
        calibox_route::dns_matcher(rules, data_dir, domain_only, perf)
    }
}

pub struct Engine {
    pub runtime: Option<Arc<crate::Runtime>>,
    accounts: HashMap<String, Arc<Account>>,
    bindings: Bindings,
    inbound_users: Arc<HashMap<String, Vec<Option<UserIdentity>>>>,
    /// The users that outbounds reference.
    outbound_users: Arc<HashMap<String, Arc<Account>>>,
    tproxy_inbounds: Arc<HashSet<String>>,
    pub(crate) udp_endpoints: crate::fullcone::Mappings,
    platform: Arc<dyn Platform>,
    pub dns: Resolver,
    dns_enabled: bool,
    tun_dns_ips: HashSet<std::net::IpAddr>,
    router: Arc<parking_lot::RwLock<Arc<Router>>>,
    dns_route: Arc<dns_route::DnsRoute>,
    inactive_route_rules: parking_lot::Mutex<Vec<calibox_route::InactiveRouteRule>>,
    route_rules: Vec<String>,
    route_perf: calibox_route::RoutePerf,
    route_store: Option<Arc<calibox_route::RouteStore>>,
    data_dir: std::path::PathBuf,
    perf: calibox_config::ResolvedPerf,
    relay_buffer_size: usize,
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    splice_pipe_size: usize,
    groups: Arc<Groups>,
    nodes: Arc<HashMap<String, Arc<dyn Handler>>>,
    direct_nodes: Arc<HashSet<String>>,
    /// Outbounds that take packets as they are.
    packet_paths: Arc<HashMap<String, calibox_transport::Path>>,
    direct_udp_transform_nodes: Arc<HashSet<String>>,
    direct_binds: Arc<HashMap<String, calibox_transport::net::BindOptions>>,
    reject_nodes: Arc<HashSet<String>>,
    /// What the outbounds can carry.
    levels: Arc<Levels>,
    qos: Option<Arc<calibox_qos::Qos>>,
    pub stats: Arc<Stats>,
    api_manage: bool,
    public_config: Value,
    has_active_tun: bool,
    tun_enable_override: std::sync::atomic::AtomicU8,
    public_nodes: Value,
    dialers: Arc<crate::dialer::Dialers>,
    switches: crate::switch::SwitchRegistry,
    runtime_config_store: parking_lot::Mutex<Option<Arc<crate::state::RuntimeConfigStore>>>,
    persist_runtime_enabled: std::sync::atomic::AtomicBool,
    yaml_persist_runtime_default: bool,
    session_overrides: parking_lot::Mutex<crate::state::SavedRuntimeConfig>,
    stat_store: parking_lot::Mutex<Option<Arc<crate::state::StatStore>>>,
    stat_loaded: std::sync::atomic::AtomicBool,
    stats_record: calibox_config::StatsRecord,
    runtime_history: parking_lot::Mutex<Option<Arc<crate::state::StatStore>>>,
    config_persist_lock: parking_lot::Mutex<()>,
    history: crate::delay::History,
    probes: tokio::sync::Semaphore,
    hc_wake: Arc<tokio::sync::Notify>,
    routing: Arc<AtomicRouting>,
    mode_cancel: Arc<parking_lot::RwLock<calibox_transport::CancellationToken>>,
    /// Like `mode_cancel` for connections in the kernel, which a reload does not end.
    kernel_cancel: parking_lot::RwLock<calibox_transport::CancellationToken>,
    pipeline: Arc<crate::pipeline::CompiledPipeline>,
    sniffer: Arc<calibox_sniffer::Sniffer>,
    mitm: Option<Arc<calibox_mitm::MitmRuntime>>,
    capture: Option<Arc<crate::capture::Capture>>,
    disabled_nodes: HashSet<String>,
    capabilities: calibox_transport::privilege::Capabilities,
    warnings: Vec<calibox_transport::privilege::RuntimeWarning>,
}
impl Engine {
    pub fn apply_published_perf(&self) {
        crate::apply_runtime_perf(&self.perf);
        crate::state::set_sqlite_cache_kb(self.perf.sqlite_cache_kb);
        // The shaper may be shared with the previous generation until this one goes live.
        if let Some(qos) = &self.qos {
            qos.set_sharing(self.router.read().has_qos_weight());
        }
    }
    pub(crate) fn set_privilege_report(
        &mut self,
        capabilities: calibox_transport::privilege::Capabilities,
        warnings: Vec<calibox_transport::privilege::RuntimeWarning>,
    ) {
        self.capabilities = capabilities;
        self.warnings = warnings;
    }
    pub(crate) fn log_level(&self) -> LogLevel {
        self.routing.load().log_level
    }
    pub(crate) fn has_active_tun(&self) -> bool {
        self.has_active_tun
    }
    pub(crate) fn has_auto_groups(&self) -> bool {
        self.groups.has_auto_groups()
    }
    pub(crate) fn flow_close_token(&self) -> calibox_transport::CancellationToken {
        self.mode_cancel.read().child_token()
    }
    fn reset_mode_connections(&self) {
        let prev = std::mem::replace(
            &mut *self.mode_cancel.write(),
            self.stats.retired.child_token(),
        );
        prev.cancel();
        std::mem::take(&mut *self.kernel_cancel.write()).cancel();
    }
    pub fn on_network_changed(&self) {
        calibox_transport::invalidate_ingress_cache();
        self.dns.on_network_changed();
        self.udp_endpoints.clear();
        self.dialers.on_network_changed();
        self.groups.on_network_changed();
        for node in self.nodes.values() {
            node.on_network_changed();
        }
    }
    pub(crate) fn apply_group_switches(&self, changed: &[String]) {
        for group in changed {
            let behavior = self
                .groups
                .switch_behavior(group)
                .or_else(|| self.dialers.group_behavior(group))
                .unwrap_or_default();
            self.switches
                .on_switch(Some(group), None, behavior, &self.groups, &self.dialers);
        }
    }
    pub(crate) async fn run_group_healthcheck_loop(self: Arc<Self>) {
        use futures_util::{StreamExt, stream};

        let specs = self.groups.auto_group_configs();
        if specs.is_empty() {
            return;
        }
        let mut next_due: Vec<Option<tokio::time::Instant>> = specs
            .iter()
            .map(|spec| (!spec.lazy).then_some(tokio::time::Instant::now()))
            .collect();

        loop {
            if self.stats.retired.is_cancelled() {
                break;
            }
            let pending = self.groups.take_pending_probes();
            let now = tokio::time::Instant::now();
            let now_ms = calibox_group::now_unix_ms();
            let mut due_indices = Vec::new();
            for (i, spec) in specs.iter().enumerate() {
                if pending.contains(&spec.name) {
                    due_indices.push(i);
                } else if next_due[i].is_some_and(|due| due <= now) {
                    if spec.lazy && !self.groups.is_lazy_active(&spec.name, now_ms) {
                        next_due[i] = None;
                        continue;
                    }
                    due_indices.push(i);
                }
            }

            if !due_indices.is_empty() {
                #[derive(Clone, Eq, Hash, PartialEq)]
                struct ProbeKey {
                    node: String,
                    url: String,
                    timeout_ms: u64,
                    expected: Option<String>,
                }

                let mut seen_keys = HashSet::new();
                let mut leaf_jobs = Vec::new();
                let start_ms = calibox_group::now_unix_ms();
                for &i in &due_indices {
                    let spec = &specs[i];
                    self.groups.mark_probed(&spec.name, start_ms);
                    for leaf in self.groups.leaf_members(&spec.name) {
                        let key = ProbeKey {
                            node: leaf,
                            url: spec.url.clone(),
                            timeout_ms: spec.timeout_ms,
                            expected: spec.expected_status.clone(),
                        };
                        if seen_keys.insert(key.clone()) {
                            leaf_jobs.push(key);
                        }
                    }
                }

                let probe_results: Vec<(ProbeKey, u16)> = stream::iter(leaf_jobs)
                    .map(|job| {
                        let engine = Arc::clone(&self);
                        async move {
                            if engine.stats.retired.is_cancelled() {
                                return (job, 0);
                            }
                            let query = calibox_webapi::Delay {
                                url: job.url.clone(),
                                timeout: Some(job.timeout_ms),
                                expected: job.expected.clone(),
                                unified: None,
                            };
                            let delay = engine.measure(&job.node, &query).await;
                            (job, delay)
                        }
                    })
                    .buffer_unordered(self.perf.probe_concurrency.max(1))
                    .collect()
                    .await;

                if self.stats.retired.is_cancelled() {
                    break;
                }

                let leaf_map: HashMap<ProbeKey, u16> = probe_results.into_iter().collect();

                for &i in &due_indices {
                    if self.stats.retired.is_cancelled() {
                        break;
                    }
                    let spec = &specs[i];
                    let mut leaf_delays = HashMap::new();
                    for leaf in self.groups.leaf_members(&spec.name) {
                        let key = ProbeKey {
                            node: leaf.clone(),
                            url: spec.url.clone(),
                            timeout_ms: spec.timeout_ms,
                            expected: spec.expected_status.clone(),
                        };
                        let delay = leaf_map.get(&key).copied().unwrap_or(0);
                        leaf_delays.insert(leaf, delay);
                    }
                    let changed = self
                        .groups
                        .apply_group_probe_results(&spec.name, &leaf_delays);
                    self.apply_group_switches(&changed);

                    let group_delay = if spec.kind == calibox_group::GroupKind::LoadBalance {
                        spec.members
                            .iter()
                            .filter_map(|m| self.groups.effective_delay(m))
                            .filter(|&d| d > 0)
                            .min()
                            .unwrap_or(0)
                    } else {
                        self.groups
                            .snapshot()
                            .into_iter()
                            .find(|(k, _, _)| *k == spec.name)
                            .and_then(|(_, _, selected)| self.groups.effective_delay(&selected))
                            .unwrap_or(0)
                    };
                    self.history.record_async(&spec.name, group_delay).await;
                    next_due[i] = Some(tokio::time::Instant::now() + spec.interval);
                }
            }

            let earliest = next_due.iter().filter_map(|&t| t).min();
            match earliest {
                Some(deadline) => {
                    tokio::select! {
                        biased;
                        _ = self.stats.retired.cancelled() => break,
                        _ = self.hc_wake.notified() => {}
                        _ = tokio::time::sleep_until(deadline) => {}
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = self.stats.retired.cancelled() => break,
                        _ = self.hc_wake.notified() => {}
                    }
                }
            }
        }
    }
    pub(crate) fn set_inactive_tun_template(&mut self, options: &calibox_tun::Config) {
        self.public_config["tun"] = json!(options);
        self.public_config["tun"]["enable"] = json!(false);
    }
    pub(crate) fn copy_routing_from(&self, previous: &Self) {
        let prev_routing = previous.routing.load();
        self.routing.store(prev_routing);
        let prev_persist = previous.persist_runtime_enabled.load(Ordering::Acquire);
        self.persist_runtime_enabled
            .store(prev_persist, Ordering::Release);
        if let Some(store) = previous.runtime_config_store.lock().clone() {
            *self.runtime_config_store.lock() = Some(store);
        }
        *self.session_overrides.lock() = previous.session_overrides.lock().clone();
        let prev_flags = previous.stats.flags();
        let stored = previous.stats.stored();
        if stored.is_some() || !prev_flags.persist {
            self.stats.set_stored(stored);
        }
        let prev_stat_store = previous.stat_store.lock().clone();
        let prev_stat_loaded = previous.stat_loaded.load(Ordering::Acquire);
        if let Some(store) = prev_stat_store {
            let mut self_store = self.stat_store.lock();
            if self_store.is_none() {
                *self_store = Some(store);
            }
        }
        let self_stat_loaded = self.stat_loaded.load(Ordering::Acquire);
        if !self_stat_loaded {
            let empty_accounts = HashMap::new();
            self.stats
                .merge_persisted(&previous.stats.persisted_snapshot(&empty_accounts));
            if prev_stat_loaded {
                self.stat_loaded.store(true, Ordering::Release);
            }
        } else if !prev_flags.persist {
            let empty_accounts = HashMap::new();
            self.stats
                .replace_with_snapshot(&previous.stats.persisted_snapshot(&empty_accounts));
            self.stat_loaded.store(prev_stat_loaded, Ordering::Release);
        }
        if prev_flags.users {
            for acc in self.accounts.values() {
                acc.set_unlimited_enabled(true);
            }
        }
        self.stats.set_flags(prev_flags);
        self.pipeline.reconfigure(crate::pipeline::PipelineFlags {
            sniffing: prev_routing.sniffing,
            mitm_active: self.mitm.as_ref().is_some_and(|m| m.is_active()),
            stats_active: prev_flags.connections || prev_flags.apps || prev_flags.users,
            tcp_splice: self.perf.linux.tcp_splice,
        });
        if !prev_flags.users {
            for acc in self.accounts.values() {
                acc.set_unlimited_enabled(false);
            }
        }
        if self.perf.linux.allocator_trim {
            crate::mem::trim_heap();
        }
    }
    pub(crate) fn flush_stats_sync(&self) {
        let _ = self.try_flush_stats();
        self.record_history();
    }
    /// Like `flush_stats_sync`, but reports whether the snapshot reached stat.db.
    fn try_flush_stats(&self) -> Result<()> {
        if !self.stats.flags().persist {
            return Ok(());
        }
        let store = self.stat_store.lock().clone();
        if let Some(store) = store {
            let snap = self.stats.persisted_snapshot(&self.accounts);
            store.save(&snap).inspect_err(|error| {
                tracing::warn!(%error, "failed to flush traffic stats to stat.db");
            })?;
        }
        Ok(())
    }
    fn stored_stats(&self) -> Result<Option<Arc<crate::state::StatStore>>, ControlError> {
        if let Some(store) = self.stat_store.lock().clone() {
            return Ok(Some(store));
        }
        if !self.data_dir.join("stat.db").is_file() {
            return Ok(None);
        }
        crate::state::StatStore::open(&self.data_dir)
            .map(|store| Some(Arc::new(store)))
            .map_err(|_| ControlError::Internal)
    }
    /// Without `persist` the history lives in memory until the core stops.
    fn record_history(&self) {
        let now = crate::state::now_epoch();
        let flags = self.stats.flags();
        if !flags.history || !crate::stat_history::clock_is_set(now) {
            return;
        }
        let mut runtime = self.runtime_history.lock();
        let store = if flags.persist {
            let store = self.stat_store.lock().clone();
            if let (Some(store), Some(memory)) = (&store, &*runtime) {
                if let Err(error) = store.absorb_history(memory) {
                    tracing::warn!(%error, "failed to save the traffic history in stat.db");
                    return;
                }
                *runtime = None;
            }
            store
        } else {
            if runtime.is_none() {
                *runtime = crate::state::StatStore::in_memory().ok().map(Arc::new);
            }
            runtime.clone()
        };
        let Some(store) = store else { return };
        let Some(batch) = self.stats.take_history() else {
            return;
        };
        if let Err(error) = store.record_history(&batch, now, &self.stats_record.retention) {
            tracing::warn!(%error, "failed to record the traffic history");
            self.stats.restore_history(batch);
        }
    }
    /// Periodic flush: `last_flushed_seq` only advances once the data is on disk, so a
    /// failed save is retried on the next round even without new traffic.
    fn flush_stats_if_dirty(&self, last_flushed_seq: &mut u64) {
        let seq = self.stats.dirty_seq();
        if seq != *last_flushed_seq {
            // Clear before flushing so concurrent writes during I/O re-arm dirty_seq.
            self.stats.clear_dirty_flag();
            if self.try_flush_stats().is_ok() {
                *last_flushed_seq = seq;
            }
        }
    }
    /// Apply the in-memory part of `PATCH /configs` on this generation.
    ///
    /// Every fallible storage step runs first and nothing in memory changes until all of
    /// them succeeded, so a failed request leaves no half-applied state. With
    /// `strict == false` storage failures are logged and the affected persistence switch
    /// keeps its old value while the rest is still applied.
    fn apply_config_switches(
        &self,
        next: Routing,
        saved: &crate::state::SavedRuntimeConfig,
        strict: bool,
    ) -> Result<(), ControlError> {
        let _persist = self.config_persist_lock.lock();
        let mut clean_saved = saved.clone();
        clean_saved.persist_enabled = None;

        // Phase 1: storage. No engine state is modified here.
        let prev_persist = self.persist_runtime_enabled.load(Ordering::Acquire);
        let mut next_persist = saved.persist_enabled.unwrap_or(prev_persist);
        let mut config_store = self.runtime_config_store.lock().clone();
        let config_result = (|| -> Result<()> {
            let mut write = crate::state::SavedRuntimeConfig::default();
            match saved.persist_enabled {
                Some(true) => {
                    write = self.session_overrides.lock().clone();
                    write.merge_from(&clean_saved);
                    write.persist_enabled = Some(true);
                }
                Some(false) => write.persist_enabled = Some(false),
                None if prev_persist && clean_saved.has_overrides() => {
                    write = clean_saved.clone();
                }
                None => return Ok(()),
            }
            if config_store.is_none() {
                config_store = if saved.persist_enabled == Some(false)
                    && !self.yaml_persist_runtime_default
                {
                    crate::state::RuntimeConfigStore::open_if_exists(&self.data_dir)?.map(Arc::new)
                } else {
                    Some(Arc::new(crate::state::RuntimeConfigStore::open(
                        &self.data_dir,
                    )?))
                };
            }
            match &config_store {
                Some(store) => store.save(&write),
                None => Ok(()),
            }
        })();
        if let Err(error) = config_result {
            tracing::warn!(error = %format!("{error:#}"), "failed to persist runtime config to config.db");
            if strict {
                return Err(ControlError::Internal);
            }
            next_persist = prev_persist;
        }

        let has_stats_patch = saved.stats_persist.is_some()
            || saved.stats_users.is_some()
            || saved.stats_connections.is_some()
            || saved.stats_apps.is_some()
            || saved.stats_history.is_some();
        let prev_stats = self.stats.flags();
        let mut next_stats = prev_stats;
        let mut opened_stats = None;
        if has_stats_patch {
            if let Some(p) = saved.stats_persist {
                next_stats.persist = p;
            }
            if let Some(u) = saved.stats_users {
                next_stats.users = u;
            }
            if let Some(c) = saved.stats_connections {
                next_stats.connections = c;
            }
            if let Some(a) = saved.stats_apps {
                next_stats.apps = a;
            }
            if let Some(h) = saved.stats_history {
                next_stats.history = h;
            }
            if next_stats.persist && self.stat_store.lock().is_none() {
                let opened = crate::state::StatStore::open(&self.data_dir).and_then(|store| {
                    let snap = if self.stat_loaded.load(Ordering::Acquire) {
                        None
                    } else {
                        Some(store.load()?)
                    };
                    Ok((Arc::new(store), snap))
                });
                match opened {
                    Ok(opened) => opened_stats = Some(opened),
                    Err(error) => {
                        tracing::warn!(error = %format!("{error:#}"), "failed to open stat.db");
                        if strict {
                            return Err(ControlError::Internal);
                        }
                        next_stats.persist = prev_stats.persist;
                    }
                }
            }
        }

        // Phase 2: commit. Nothing below can fail.
        if saved.persist_enabled.is_some() {
            self.persist_runtime_enabled
                .store(next_persist, Ordering::Release);
        }
        if let Some(store) = config_store {
            *self.runtime_config_store.lock() = Some(store);
        }
        if has_stats_patch {
            if let Some((store, snap)) = opened_stats {
                if let Some(snap) = snap
                    && !self.stat_loaded.swap(true, Ordering::AcqRel)
                {
                    self.stats.merge_persisted(&snap);
                    for (name, up, down) in &snap.accounts {
                        if let Some(acc) = self.accounts.get(name) {
                            acc.restore_usage(*up, *down);
                        }
                    }
                    self.stats.set_stored(Some(Arc::new(snap)));
                }
                *self.stat_store.lock() = Some(store);
            } else if prev_stats.persist && !next_stats.persist {
                self.flush_stats_sync();
            }
            if next_stats.users && !prev_stats.users {
                for acc in self.accounts.values() {
                    acc.set_unlimited_enabled(true);
                }
            }
            self.stats.set_flags(next_stats);
            self.pipeline
                .set_stats_active(next_stats.connections || next_stats.apps || next_stats.users);
            if !next_stats.users && prev_stats.users {
                for acc in self.accounts.values() {
                    acc.set_unlimited_enabled(false);
                }
            }
            if next_stats.persist {
                self.flush_stats_sync();
            }
        }
        let prev_mode = self.routing.load().mode;
        self.routing.store(next);
        if next.mode != prev_mode && next.mode_switch_behavior == ModeSwitchBehavior::ResetConn {
            self.reset_mode_connections();
        }
        self.pipeline.set_sniffing(next.sniffing);
        if let Some(level) = saved.log_level {
            calibox_webapi::monitor::set_log_level(level.as_str());
        }
        if clean_saved.has_overrides() {
            self.session_overrides.lock().merge_from(&clean_saved);
        }
        Ok(())
    }
    pub(crate) fn save_fakeip_restart_snapshot(&self) {
        if let Some(pool) = &self.dns.pool
            && let Err(error) = pool.save_restart_snapshot()
        {
            tracing::warn!(%error, "failed to save Fake-IP restart snapshot to fakeip.db");
        }
    }
    pub(crate) async fn run_stats_loop(self: Arc<Self>) {
        let mut previous = {
            let t = self.stats.traffic();
            (
                t["upTotal"].as_u64().unwrap_or(0),
                t["downTotal"].as_u64().unwrap_or(0),
            )
        };
        let mut last_flushed_seq = self.stats.dirty_seq();
        let mut ticks: u64 = 0;
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = self.stats.retired.cancelled() => {
                    self.flush_stats_sync();
                    break;
                }
                _ = ticker.tick() => {}
            }
            self.stats.tick_rate_step(&mut previous);
            ticks = ticks.wrapping_add(1);
            if ticks.is_multiple_of(self.perf.dynamic_tick_secs.max(1)) {
                let idle = Duration::from_secs(self.perf.dynamic_shrink_idle_secs);
                let router_shrank = self.router.read().maintain_cache(idle);
                let dns_shrank = self.dns.maintain_caches(idle);
                if (router_shrank || dns_shrank) && self.perf.linux.allocator_trim {
                    let _ = tokio::task::spawn_blocking(crate::mem::trim_heap).await;
                }
            }
            let flags = self.stats.flags();
            if ticks.is_multiple_of(self.stats_record.interval.as_secs())
                && (flags.persist || flags.history)
            {
                let engine = self.clone();
                let mut seq = last_flushed_seq;
                if let Ok(seq) = tokio::task::spawn_blocking(move || {
                    if flags.persist {
                        engine.flush_stats_if_dirty(&mut seq);
                    }
                    engine.record_history();
                    seq
                })
                .await
                {
                    last_flushed_seq = seq;
                }
            }
        }
    }
    pub(crate) fn persist_runtime_config(
        &self,
        saved: &crate::state::SavedRuntimeConfig,
    ) -> Result<(), ControlError> {
        let _persist = self.config_persist_lock.lock();
        self.session_overrides.lock().merge_from(saved);
        if self.persist_runtime_enabled.load(Ordering::Acquire)
            && let Some(store) = self.runtime_config_store.lock().clone()
        {
            store.save(saved).map_err(|_| ControlError::Internal)?;
        }
        Ok(())
    }

    fn persisted_overrides_count(&self) -> usize {
        if let Some(store) = self.runtime_config_store.lock().clone() {
            return store.count_entries().unwrap_or(0);
        }
        crate::state::RuntimeConfigStore::open_if_exists(&self.data_dir)
            .ok()
            .flatten()
            .and_then(|s| s.count_entries().ok())
            .unwrap_or(0)
    }

    fn baseline_value_for_key(&self, cfg: &Config, key: &str) -> Option<Value> {
        let has_any_users = !cfg.users.is_empty() || !self.inbound_users.is_empty();
        let base_stats = cfg
            .stats
            .resolve(cfg.api.enable, has_any_users, cfg.perf.route);
        let base_tun = cfg
            .proxy
            .tun
            .as_ref()
            .map(|t| t.options.clone())
            .or_else(|| {
                self.runtime
                    .as_ref()
                    .and_then(|rt| rt.tun_template.read().as_ref().map(|t| t.options.clone()))
            })
            .unwrap_or_default();
        match key {
            "mode" => serde_json::to_value(cfg.config.mode).ok(),
            "mode-switch-behavior" => serde_json::to_value(cfg.config.mode_switch_behavior).ok(),
            "log-level" => Some(json!(cfg.config.log_level.as_str())),
            "find-process" => serde_json::to_value(cfg.perf.route.find_process).ok(),
            "sniffing" => Some(json!(cfg.sniffer.enable)),
            "unified-delay" => Some(json!(cfg.config.unified_delay)),
            "allow-lan" => cfg.allow_lan().map(|v| json!(v)),
            "stats.persist" => Some(json!(base_stats.persist)),
            "stats.users" => Some(json!(base_stats.users)),
            "stats.connections" => Some(json!(base_stats.connections)),
            "stats.apps" => Some(json!(base_stats.apps)),
            "stats.history" => Some(json!(base_stats.history)),
            "tun.enable" => Some(json!(cfg.proxy.tun.is_some())),
            "tun.stack" => serde_json::to_value(base_tun.stack).ok(),
            "tun.mtu" => Some(json!(base_tun.mtu)),
            "tun.forward-icmp" => serde_json::to_value(base_tun.forward_icmp).ok(),
            "tun.auto-route" => Some(json!(base_tun.auto_route)),
            "tun.linux.auto-redirect" => Some(json!(base_tun.linux.auto_redirect)),
            "tun.strict-route" => Some(json!(base_tun.strict_route)),
            "tun.endpoint-independent-nat" => Some(json!(base_tun.endpoint_independent_nat)),
            "dns.enable" => Some(json!(cfg.dns.enable)),
            "dns.dns-hijack" => Some(json!(cfg.dns.dns_hijack)),
            "dns.ipv6" => Some(json!(cfg.dns.ipv6)),
            "dns.mode" => Some(json!(cfg.dns.mode)),
            "dns.prefer" => serde_json::to_value(cfg.dns.prefer).ok(),
            "dns.cache.algorithm" => serde_json::to_value(cfg.dns.cache.algorithm).ok(),
            "dns.ns" => Some(json!(cfg.dns.ns)),
            "dns.base-ns" => Some(json!(cfg.dns.base_ns)),
            "dns.proxy-ns" => Some(json!(cfg.dns.proxy_ns)),
            "dns.update-ns" => Some(json!(cfg.dns.update_ns)),
            "dns.fake-ip.ipv4-range" => Some(
                serde_json::to_value(&cfg.dns.fake_ip)
                    .ok()
                    .and_then(|v| v.get("ipv4-range").cloned())
                    .unwrap_or_else(|| json!([])),
            ),
            "dns.fake-ip.ipv6-range" => Some(
                serde_json::to_value(&cfg.dns.fake_ip)
                    .ok()
                    .and_then(|v| v.get("ipv6-range").cloned())
                    .unwrap_or_else(|| json!([])),
            ),
            "dns.fake-ip.mode" => serde_json::to_value(cfg.dns.fake_ip.mode).ok(),
            _ => None,
        }
    }

    fn apply_reverted_in_memory_state(
        &self,
        base_cfg: &Config,
        remaining: &crate::state::SavedRuntimeConfig,
    ) -> Result<(), ControlError> {
        let _persist = self.config_persist_lock.lock();
        let has_any_users = !base_cfg.users.is_empty() || !self.inbound_users.is_empty();
        let mut next_stats =
            base_cfg
                .stats
                .resolve(base_cfg.api.enable, has_any_users, base_cfg.perf.route);
        if let Some(p) = remaining.stats_persist {
            next_stats.persist = p;
        }
        if let Some(u) = remaining.stats_users {
            next_stats.users = u;
        }
        if let Some(c) = remaining.stats_connections {
            next_stats.connections = c;
        }
        if let Some(a) = remaining.stats_apps {
            next_stats.apps = a;
        }
        if let Some(h) = remaining.stats_history {
            next_stats.history = h;
        }
        let prev_stats = self.stats.flags();
        if next_stats != prev_stats {
            if next_stats.persist && self.stat_store.lock().is_none() {
                let store = Arc::new(
                    crate::state::StatStore::open(&self.data_dir)
                        .map_err(|_| ControlError::Internal)?,
                );
                if !self.stat_loaded.swap(true, Ordering::AcqRel) {
                    let snap = store.load().map_err(|_| ControlError::Internal)?;
                    self.stats.merge_persisted(&snap);
                    for (name, up, down) in &snap.accounts {
                        if let Some(acc) = self.accounts.get(name) {
                            acc.restore_usage(*up, *down);
                        }
                    }
                    self.stats.set_stored(Some(Arc::new(snap)));
                }
                *self.stat_store.lock() = Some(store);
            } else if prev_stats.persist && !next_stats.persist {
                self.flush_stats_sync();
            }
            if next_stats.users && !prev_stats.users {
                for acc in self.accounts.values() {
                    acc.set_unlimited_enabled(true);
                }
            }
            self.stats.set_flags(next_stats);
            self.pipeline
                .set_stats_active(next_stats.connections || next_stats.apps || next_stats.users);
            if !next_stats.users && prev_stats.users {
                for acc in self.accounts.values() {
                    acc.set_unlimited_enabled(false);
                }
            }
            if next_stats.persist {
                self.flush_stats_sync();
            }
        }

        let next_routing = Routing {
            mode: remaining.mode.unwrap_or(base_cfg.config.mode),
            mode_switch_behavior: remaining
                .mode_switch_behavior
                .unwrap_or(base_cfg.config.mode_switch_behavior),
            log_level: remaining.log_level.unwrap_or(base_cfg.config.log_level),
            process: remaining
                .find_process
                .unwrap_or(base_cfg.perf.route.find_process),
            sniffing: remaining.sniffing.unwrap_or(base_cfg.sniffer.enable),
            unified_delay: remaining
                .unified_delay
                .unwrap_or(base_cfg.config.unified_delay),
        };
        let prev = self.routing.load();
        self.routing.store(next_routing);
        if next_routing.mode != prev.mode
            && next_routing.mode_switch_behavior == ModeSwitchBehavior::ResetConn
        {
            self.reset_mode_connections();
        }
        self.pipeline.set_sniffing(next_routing.sniffing);
        if next_routing.log_level != prev.log_level {
            calibox_webapi::monitor::set_log_level(next_routing.log_level.as_str());
        }
        *self.session_overrides.lock() = remaining.clone();
        Ok(())
    }
    fn intercepts_dns(&self, flow: &Flow) -> bool {
        self.dns.intercepts(flow.target.port)
            || (self.dns_enabled
                && flow.target.port == 53
                && flow
                    .target
                    .host
                    .ip()
                    .is_some_and(|ip| self.tun_dns_ips.contains(&ip.to_canonical())))
    }
    pub(crate) fn reload_router(&self) -> Result<()> {
        let dynamic = match &self.route_store {
            Some(store) => store.list_rules()?,
            None => Vec::new(),
        };
        let (router, inactive) = build::build_route_table(
            &self.route_rules,
            &dynamic,
            &self.data_dir,
            self.route_perf,
            &self.groups,
            &self.levels,
        )?;
        let dns_router = dns_route::DnsRoute::compile(
            &self.dns_route.rules,
            &self.data_dir,
            self.route_perf,
            &self.groups,
        )?;
        self.dns
            .reload_filters(&dns_rules(&self.data_dir, self.route_perf))?;
        *self.dns_route.own.write() = dns_router;
        if let Some(qos) = &self.qos {
            qos.set_sharing(router.has_qos_weight());
        }
        *self.router.write() = Arc::new(router);
        *self.inactive_route_rules.lock() = inactive;
        Ok(())
    }
    fn selection_guard(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, ControlError> {
        let runtime = self.runtime.as_ref().ok_or(ControlError::Internal)?;
        let guard = runtime.operation.blocking_lock();
        if !std::ptr::eq(runtime.current.read().as_ptr(), self) || self.stats.retired.is_cancelled()
        {
            return Err(ControlError::Invalid);
        }
        Ok(guard)
    }
    async fn measure(&self, name: &str, query: &calibox_webapi::Delay) -> u16 {
        let resolved = self.groups.resolve(name).ok();
        let probe = async {
            let node = resolved.as_deref().context("unknown node")?;
            let handler = self.nodes.get(node).context("unavailable node")?;
            let _slot = self.probes.acquire().await?;
            let unified = query
                .unified
                .unwrap_or_else(|| self.routing.load().unified_delay);
            crate::delay::probe(
                handler.as_ref(),
                &query.url,
                query.timeout.unwrap_or(5000),
                query.expected.as_deref(),
                unified,
            )
            .await
        };
        let delay = probe.await.unwrap_or(0);
        if let Some(node) = resolved {
            if self.groups.resolve(name).ok().as_deref() == Some(node.as_str()) {
                self.history.record_async(name, delay).await;
                if node != name {
                    self.history.record_async(&node, delay).await;
                }
            } else if node != name {
                self.history.record_async(&node, delay).await;
            }
        } else {
            self.history.record_async(name, delay).await;
        }
        delay
    }
    fn account(&self, flow: &Flow) -> Result<Option<&Arc<Account>>> {
        ensure!(!self.stats.retired.is_cancelled(), "retired generation");
        let (Some(index), Some(list)) = (
            flow.origin.client.user,
            self.bindings.get(&flow.origin.client.inbound),
        ) else {
            return Ok(None);
        };
        let account = list
            .get(index)
            .context("invalid authenticated user index")?
            .as_ref();
        if let Some(account) = account {
            account.check()?;
        }
        Ok(account)
    }
    /// Compiles one rule to check it. Fails if the rule would be left out.
    fn probe_route_rule(&self, rule: &str) -> Result<Router, ControlError> {
        let perf = calibox_route::RoutePerf {
            route_cache_max: 0,
            ..self.route_perf
        };
        Router::new_with_perf(&[rule.to_owned()], &self.data_dir, perf)
            .ok()
            .filter(|router| router.ignored().is_empty())
            .filter(|router| build::check_levels(router, &self.levels).is_ok())
            .ok_or(ControlError::Invalid)
    }
    pub(crate) fn needs_owner(&self) -> bool {
        self.dispatcher().owner_lookup().any()
    }
    pub(crate) fn dispatcher(&self) -> Dispatcher {
        Dispatcher {
            _dns_route: self.dns_route.clone(),
            platform: self.platform.clone(),
            dns: self.dns.clone(),
            router: self.router.read().clone(),
            find: self.perf.route,
            groups: self.groups.clone(),
            nodes: self.nodes.clone(),
            direct_nodes: self.direct_nodes.clone(),
            packet_paths: self.packet_paths.clone(),
            direct_udp_transform_nodes: self.direct_udp_transform_nodes.clone(),
            direct_binds: self.direct_binds.clone(),
            reject_nodes: self.reject_nodes.clone(),
            levels: self.levels.clone(),
            qos: self.qos.clone(),
            inbound_users: self.inbound_users.clone(),
            outbound_users: self.outbound_users.clone(),
            tproxy_inbounds: self.tproxy_inbounds.clone(),
            stats: self.stats.clone(),
            dialers: self.dialers.clone(),
            switches: self.switches.clone(),
            routing: self.routing.clone(),
            mode_cancel: self.mode_cancel.clone(),
            pipeline: self.pipeline.clone(),
            sniffer: self.sniffer.clone(),
            relay_buffer_size: self.relay_buffer_size,
            capture: self.capture.clone(),
        }
    }

    pub(crate) async fn associate_udp(
        &self,
        flow: Flow,
        mappings: Option<&crate::fullcone::PacketHandler>,
    ) -> Result<Option<calibox_transport::udp::Association>> {
        let account = self.account(&flow)?.cloned();
        if self.intercepts_dns(&flow) {
            return Ok(None);
        }
        let dispatcher = self.dispatcher();
        let pre = dispatcher.prepare(&flow).await?;
        if self.routing.load().sniffing
            && let Some(plan) = dispatcher.udp_plan(&flow, &pre)
        {
            return Ok(Some(Box::new(crate::sniff::SniffingUdp::new(
                dispatcher,
                flow,
                pre,
                account,
                mappings.cloned(),
                plan,
            ))));
        }
        if self.routing.load().sniffing
            && let Some(plan) = dispatcher.udp_detection(&flow, &pre)
        {
            let sniffer = dispatcher.sniffer.clone();
            let mappings = mappings.cloned();
            let (detection, asked) = remote_detection(plan.domain());
            let mut session: crate::sniff::EstablishFut = Box::pin(async move {
                dispatcher
                    .establish_udp(flow, pre, account, mappings, None, Some(detection))
                    .await
            });
            return Ok(Some(tokio::select! {
                session = &mut session => session?,
                Ok(answer) = asked => Box::new(crate::sniff::SniffingUdp::detecting(
                    sniffer, plan, session, answer,
                )),
            }));
        }
        Ok(Some(
            dispatcher
                .establish_udp(flow, pre, account, mappings.cloned(), None, None)
                .await?,
        ))
    }
}
