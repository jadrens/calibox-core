use super::{Engine, Routing};
use calibox_config::LogLevel;
use calibox_webapi::{Control, ControlError};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
};

#[async_trait::async_trait]
impl Control for Engine {
    fn close_connections(&self, id: Option<&str>) -> Result<(), ControlError> {
        self.stats
            .close(id)
            .then_some(())
            .ok_or(ControlError::NotFound)
    }
    async fn delay(
        &self,
        name: &str,
        group: bool,
        mut query: calibox_webapi::Delay,
    ) -> Result<Value, ControlError> {
        use futures_util::{StreamExt, stream};
        if group
            && query.url.trim().is_empty()
            && let Some((def_url, def_timeout, def_expected)) = self.groups.auto_test_params(name)
        {
            query.url = def_url;
            query.timeout.get_or_insert(def_timeout);
            if query.expected.is_none() {
                query.expected = def_expected;
            }
        }
        if !(1..=60000).contains(&query.timeout.unwrap_or(5000)) {
            return Err(ControlError::Invalid);
        }
        crate::delay::validate(&query.url, query.expected.as_deref())
            .map_err(|_| ControlError::Invalid)?;
        if !group {
            self.groups
                .resolve(name)
                .map_err(|_| ControlError::NotFound)?;
            let delay = self.measure(name, &query).await;
            if self.nodes.contains_key(name) {
                let changed = self.groups.update_node_delay(name, delay);
                self.apply_group_switches(&changed);
            }
            if delay == 0 {
                return Err(ControlError::Timeout);
            }
            return Ok(json!({"delay":delay}));
        }
        let kind = self.groups.group_kind(name).ok_or(ControlError::NotFound)?;
        let (_, members, _) = self
            .groups
            .snapshot()
            .into_iter()
            .find(|(key, _, _)| *key == name)
            .ok_or(ControlError::NotFound)?;
        if kind.supports_fix() {
            let _ = self.groups.clear_fixed(name);
        }
        let query = &query;
        let result: HashMap<String, u16> = stream::iter(members.to_vec())
            .map(|member| async move {
                let delay = self.measure(&member, query).await;
                (member, delay)
            })
            .buffer_unordered(self.perf.probe_concurrency.max(1))
            .collect()
            .await;
        if !self.stats.retired.is_cancelled() {
            let mut leaf_delays = HashMap::new();
            for (member, &delay) in &result {
                if self.groups.has_group(member) {
                    if !self.groups.is_load_balance(member)
                        && let Ok(leaf) = self.groups.resolve(member)
                    {
                        leaf_delays.entry(leaf).or_insert(delay);
                    }
                } else {
                    leaf_delays.insert(member.clone(), delay);
                }
            }
            let changed = self.groups.apply_group_probe_results(name, &leaf_delays);
            self.apply_group_switches(&changed);
        }
        if kind == calibox_group::GroupKind::LoadBalance {
            let group_delay = result
                .values()
                .copied()
                .filter(|&d| d > 0)
                .min()
                .unwrap_or(0);
            self.history.record_async(name, group_delay).await;
        } else if let Some((_, _, current_selected)) = self
            .groups
            .snapshot()
            .into_iter()
            .find(|(key, _, _)| *key == name)
            && let Some(&delay) = result.get(&current_selected)
        {
            self.history.record_async(name, delay).await;
        }
        Ok(json!(result))
    }
    fn flush_dns(&self) -> Result<(), ControlError> {
        self.dns.flush_dns();
        Ok(())
    }
    async fn dns_query(&self, name: &str, kind: &str) -> Result<Value, ControlError> {
        self.dns
            .query(name, kind)
            .await
            .map_err(|_| ControlError::Invalid)
    }
    async fn manage(&self, action: &str, body: Value) -> Result<(), ControlError> {
        self.runtime
            .as_ref()
            .ok_or(ControlError::Unsupported)?
            .manage(self, action, body)
            .await
    }
    fn is_startup_config_path(&self, path: &str) -> bool {
        let Some(runtime) = &self.runtime else {
            return false;
        };
        match (
            std::path::Path::new(path).canonicalize(),
            runtime.path.canonicalize(),
        ) {
            (Ok(given), Ok(startup)) => given == startup,
            _ => false,
        }
    }
    fn config_file_manage_enabled(&self) -> bool {
        self.api_manage
    }
    fn get_config_file(
        &self,
    ) -> Result<calibox_webapi::ConfigFileSnapshot, calibox_webapi::ConfigFileError> {
        if !self.api_manage {
            return Err(calibox_webapi::ConfigFileError::Forbidden(
                "Configuration file management requires api.secret and api.manage: true",
            ));
        }
        self.runtime
            .as_ref()
            .ok_or(calibox_webapi::ConfigFileError::Unsupported)?
            .get_config_file()
    }
    fn check_config_file(&self, content: String) -> Result<(), calibox_webapi::ConfigFileError> {
        if !self.api_manage {
            return Err(calibox_webapi::ConfigFileError::Forbidden(
                "Configuration file management requires api.secret and api.manage: true",
            ));
        }
        self.runtime
            .as_ref()
            .ok_or(calibox_webapi::ConfigFileError::Unsupported)?
            .check_config_file(&content)
    }
    async fn put_config_file(
        &self,
        req: calibox_webapi::PutConfigFileRequest,
    ) -> Result<calibox_webapi::PutConfigFileResponse, calibox_webapi::ConfigFileError> {
        if !self.api_manage {
            return Err(calibox_webapi::ConfigFileError::Forbidden(
                "Configuration file management requires api.secret and api.manage: true",
            ));
        }
        self.runtime
            .as_ref()
            .ok_or(calibox_webapi::ConfigFileError::Unsupported)?
            .put_config_file(self, req)
            .await
    }
    fn users(&self) -> Value {
        Value::Object(
            self.accounts
                .iter()
                .map(|(name, account)| (name.clone(), account.snapshot()))
                .collect(),
        )
    }
    fn configs(&self) -> Value {
        let routing = self.routing.load();
        let mut config = self.public_config.clone();
        config["mode"] = json!(routing.mode);
        config["mode-switch-behavior"] = json!(routing.mode_switch_behavior);
        config["log-level"] = json!(routing.log_level);
        config["find-process"] = json!(routing.process);
        config["sniffing"] = json!(routing.sniffing);
        config["unified-delay"] = json!(routing.unified_delay);
        config["stats"] = json!(self.stats.flags());
        config["persist-runtime-config"] =
            json!(self.persist_runtime_enabled.load(Ordering::Acquire));
        config["persisted-overrides-count"] = json!(self.persisted_overrides_count());
        config["warnings-count"] = json!(self.warnings.len());
        match self.tun_enable_override.load(Ordering::Acquire) {
            1 => config["tun"]["enable"] = json!(false),
            2 => config["tun"]["enable"] = json!(true),
            _ => {}
        }
        config
    }
    fn warnings(&self) -> Value {
        json!({
            "warnings": self.warnings,
            "capabilities": self.capabilities,
        })
    }
    fn config_overrides(&self) -> Result<Value, ControlError> {
        let _persist = self.config_persist_lock.lock();
        let persist_enabled = self.persist_runtime_enabled.load(Ordering::Acquire);
        let cached_store = self.runtime_config_store.lock().clone();
        let store = match cached_store {
            Some(s) => Some(s),
            None => crate::state::RuntimeConfigStore::open_if_exists(&self.data_dir)
                .map_err(|_| ControlError::Internal)?
                .map(Arc::new),
        };
        let entries = match store {
            Some(s) => s.list_entries().map_err(|_| ControlError::Internal)?,
            None => Vec::new(),
        };
        let base_cfg = self
            .runtime
            .as_ref()
            .and_then(|rt| rt.load_baseline_config().ok());
        let items: Vec<Value> = entries
            .into_iter()
            .map(|entry| {
                let mut obj = serde_json::Map::new();
                let base_val = base_cfg
                    .as_ref()
                    .and_then(|cfg| self.baseline_value_for_key(cfg, &entry.key));
                obj.insert("key".to_owned(), json!(entry.key));
                obj.insert("category".to_owned(), json!(entry.category));
                obj.insert("value".to_owned(), entry.value);
                if let Some(bv) = base_val {
                    obj.insert("base_value".to_owned(), bv);
                }
                obj.insert("active".to_owned(), json!(persist_enabled));
                obj.insert("updated_at".to_owned(), json!(entry.updated_at));
                Value::Object(obj)
            })
            .collect();
        Ok(json!({
            "persist_enabled": persist_enabled,
            "yaml_default": self.yaml_persist_runtime_default,
            "count": items.len(),
            "items": items,
        }))
    }
    fn delete_config_override(&self, key: Option<&str>) -> Result<Value, ControlError> {
        if let Some(k) = key
            && !crate::state::is_valid_override_key(k)
        {
            return Err(ControlError::Invalid);
        }
        let guard = self.selection_guard()?;
        let runtime = self.runtime.as_ref().ok_or(ControlError::Unsupported)?;

        let mut remaining_session = self.session_overrides.lock().clone();
        let cached_store = self.runtime_config_store.lock().clone();
        let store_opt = match cached_store {
            Some(s) => Some(s),
            None => crate::state::RuntimeConfigStore::open_if_exists(&self.data_dir)
                .map_err(|_| ControlError::Internal)?
                .map(Arc::new),
        };

        let needs_gen_reload = match key {
            Some(k) => {
                let removed_db = match &store_opt {
                    Some(s) => s
                        .remove_key(k)
                        .map_err(|_| ControlError::Internal)?
                        .ok_or(ControlError::Invalid)?,
                    None => false,
                };
                let removed_mem = remaining_session
                    .remove_key(k)
                    .ok_or(ControlError::Invalid)?;
                if !removed_db && !removed_mem {
                    return Err(ControlError::NotFound);
                }
                crate::state::override_key_needs_generation_reload(k)
            }
            None => {
                let had_gen_patch = !runtime.dns_patch.read().is_empty()
                    || !runtime.tun_patch.read().is_empty()
                    || runtime.tun_override.read().is_some()
                    || runtime.allow_lan.read().is_some();
                if let Some(s) = &store_opt {
                    s.clear_overrides().map_err(|_| ControlError::Internal)?;
                }
                remaining_session.clear_overrides();
                had_gen_patch
            }
        };

        if let Some(s) = &store_opt
            && let Ok(db_state) = s.load()
        {
            if self.persist_runtime_enabled.load(Ordering::Acquire) {
                remaining_session = crate::state::SavedRuntimeConfig {
                    persist_enabled: None,
                    ..db_state
                };
            }
        }

        let base_cfg = runtime
            .load_baseline_config()
            .map_err(|_| ControlError::Invalid)?;

        #[cfg(unix)]
        let host_vpn = crate::android_bridge::has_host_vpn_control();
        #[cfg(not(unix))]
        let host_vpn = false;

        let tun_key_touched = key.is_none_or(|k| matches!(k, "tun" | "tun-enable" | "tun.enable"));
        if host_vpn && tun_key_touched {
            #[cfg(unix)]
            {
                let wanted = remaining_session
                    .tun_enable
                    .unwrap_or_else(|| base_cfg.proxy.tun.is_some());
                let _ = crate::android_bridge::request_host_vpn_tun(wanted);
            }
        }

        let active_engine = if needs_gen_reload {
            let next_tun_override = if host_vpn {
                None
            } else {
                remaining_session.tun_enable
            };
            let next_dns = remaining_session.dns_patch.clone().unwrap_or_default();
            let next_tun = remaining_session.tun_patch.clone().unwrap_or_default();
            let rebuilt = runtime.replace_runtime_patches_locked(
                self,
                next_tun_override,
                next_dns,
                next_tun,
                remaining_session.allow_lan,
                &guard,
            )?;
            rebuilt.apply_reverted_in_memory_state(&base_cfg, &remaining_session)?;
            if host_vpn && tun_key_touched {
                rebuilt.tun_enable_override.store(0, Ordering::Release);
            }
            rebuilt
        } else {
            self.apply_reverted_in_memory_state(&base_cfg, &remaining_session)?;
            if let Some(active) = runtime.current.read().upgrade() {
                active
            } else {
                return self.config_overrides();
            }
        };

        active_engine.config_overrides()
    }
    fn patch_configs(&self, patch: Value) -> Result<(), ControlError> {
        // Pre-validate payload syntax before taking the runtime operation lock.
        parse_config_patch(&patch, self.routing.load())?;
        let guard = self.selection_guard()?;
        let current = self.routing.load();
        let (next, mut saved, tun_wanted) = parse_config_patch(&patch, current)?;

        #[cfg(unix)]
        let host_vpn = crate::android_bridge::has_host_vpn_control();
        #[cfg(not(unix))]
        let host_vpn = false;

        if let Some(wanted) = tun_wanted {
            if host_vpn {
                #[cfg(unix)]
                {
                    crate::android_bridge::request_host_vpn_tun(wanted)?;
                }
            } else {
                let runtime = self.runtime.as_ref().ok_or(ControlError::Unsupported)?;
                if runtime.has_inherited_vpn() && !wanted {
                    return Err(ControlError::Unsupported);
                }
            }
        }

        let needs_generation_reload = (!host_vpn && tun_wanted.is_some())
            || saved.dns_patch.is_some()
            || saved.tun_patch.is_some()
            || saved.allow_lan.is_some();

        if needs_generation_reload {
            let runtime = self.runtime.as_ref().ok_or(ControlError::Unsupported)?;
            if !host_vpn && let Some(wanted) = tun_wanted {
                saved.tun_enable = Some(wanted);
            }
            let active = runtime.apply_runtime_patches_locked(
                self,
                if host_vpn { None } else { tun_wanted },
                saved.dns_patch.as_ref(),
                saved.tun_patch.as_ref(),
                saved.allow_lan,
                &guard,
            )?;
            // The generation is already switched: a storage failure here must not turn the
            // request into an error that hides the applied TUN/DNS change.
            active.apply_config_switches(next, &saved, false)?;
            if host_vpn && let Some(wanted) = tun_wanted {
                active
                    .tun_enable_override
                    .store(if wanted { 2 } else { 1 }, Ordering::Release);
            }
            return Ok(());
        }

        if saved != crate::state::SavedRuntimeConfig::default() {
            self.apply_config_switches(next, &saved, true)?;
        }

        if let Some(wanted) = tun_wanted
            && host_vpn
        {
            self.tun_enable_override
                .store(if wanted { 2 } else { 1 }, Ordering::Release);
        }
        Ok(())
    }
    fn proxies(&self) -> Value {
        let mut result = self.public_nodes.clone();
        for snap in self.groups.snapshots() {
            let mut entry = json!({
                "name": snap.name,
                "type": snap.kind.api_type(),
                "all": snap.all,
                "now": snap.now,
                "switch-behavior": snap.switch_behavior.as_str(),
                "history": []
            });
            if let Some(fixed) = snap.fixed {
                entry["fixed"] = json!(fixed);
            }
            if snap.hidden {
                entry["hidden"] = json!(true);
            }
            if let Some(icon) = snap.icon {
                entry["icon"] = json!(icon);
            }
            if let Some(url) = snap.test_url {
                entry["testUrl"] = json!(url);
            }
            if let Some(exp) = snap.expected_status {
                entry["expectedStatus"] = json!(exp);
            }
            result[snap.name] = entry;
        }
        for (name, proxy) in result.as_object_mut().unwrap() {
            let history = self.history.get(name);
            if self.disabled_nodes.contains(name) || self.groups.node_alive(name) == Some(false) {
                proxy["alive"] = json!(false);
            } else if let Some(last) = history.as_array().and_then(|list| list.last()) {
                proxy["alive"] = json!(last["delay"] != 0);
            }
            proxy["history"] = history;
        }
        result
    }
    fn rules(&self) -> Value {
        let router = self.router.read().clone();
        Value::Array(
            router
                .rules()
                .map(|rule| {
                    json!({
                        "type":rule.kind, "payload":rule.payload, "proxy":rule.target
                    })
                })
                .collect(),
        )
    }
    fn connections(&self) -> Value {
        self.stats.connections()
    }
    fn traffic(&self) -> Value {
        self.stats.traffic()
    }
    fn stats(&self, scope: calibox_webapi::StatsScope) -> Result<Value, ControlError> {
        let stored = match scope {
            calibox_webapi::StatsScope::All => None,
            calibox_webapi::StatsScope::Runtime => self.stats.stored(),
        };
        let mut body = self
            .stats
            .detailed_stats_since(Some(&self.accounts), stored.as_deref());
        body["startedAt"] = json!(crate::stat_history::rfc3339(
            crate::stat_history::started_at()
        ));
        Ok(body)
    }
    fn reset_stats(&self) -> Result<(), ControlError> {
        if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        }
        self.stats.reset();
        for acc in self.accounts.values() {
            acc.reset_unlimited_usage();
        }
        if let Some(store) = self.stored_stats()? {
            store.clear().map_err(|_| ControlError::Internal)?;
        }
        Ok(())
    }
    fn stats_history(&self, query: calibox_webapi::HistoryQuery) -> Result<Value, ControlError> {
        let now = crate::state::now_epoch();
        let request = crate::stat_history::Request::parse(query, now)?;
        let flags = self.stats.flags();
        let store = if request.scope == calibox_webapi::StatsScope::Runtime && !flags.persist {
            self.runtime_history.lock().clone()
        } else {
            self.stored_stats()?
        };
        let mut body = match store {
            Some(store) => store.history(&request).map_err(|error| {
                tracing::warn!(%error, "failed to read the traffic history from stat.db");
                ControlError::Internal
            })?,
            None => request.empty(),
        };
        body["enabled"] = json!(flags.history);
        body["persist"] = json!(flags.persist);
        Ok(body)
    }
    fn clear_stats_history(&self) -> Result<(), ControlError> {
        if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        }
        if let Some(store) = self.stored_stats()? {
            store.clear_history().map_err(|_| ControlError::Internal)?;
        }
        *self.runtime_history.lock() = None;
        self.stats.discard_history();
        Ok(())
    }
    fn dialers(&self, name: Option<&str>) -> Result<Value, ControlError> {
        self.dialers.snapshot(name)
    }
    fn set_dialer(&self, name: &str, choice: Option<&str>) -> Result<(), ControlError> {
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let behavior = self.dialers.behavior_for_change(name, choice);
        let affected = self.dialers.change(name, choice)?;
        if !affected.is_empty() {
            self.switches
                .on_switch(None, Some(&affected), behavior, &self.groups, &self.dialers);
        }
        Ok(())
    }
    fn select(&self, group: &str, name: &str) -> Result<(), ControlError> {
        let Some(kind) = self.groups.group_kind(group) else {
            if self.nodes.contains_key(group) || self.dialers.has_group(group) {
                return Err(ControlError::Invalid);
            }
            return Err(ControlError::NotFound);
        };
        if !self.groups.has_member(group, name) {
            return Err(ControlError::Invalid);
        }
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        match kind {
            calibox_group::GroupKind::Select => {
                let current_direct = self
                    .groups
                    .snapshot()
                    .into_iter()
                    .find(|(key, _, _)| *key == group)
                    .map(|(_, _, now)| now);
                if current_direct.as_deref() == Some(name) {
                    return Ok(());
                }
                let affected_dialers = self.dialers.select(&self.groups, group, name)?;
                let behavior = self
                    .groups
                    .switch_behavior(group)
                    .or_else(|| self.dialers.group_behavior(group))
                    .unwrap_or_default();
                let affected_opt = self.dialers.has_group(group).then_some(&affected_dialers);
                self.switches.on_switch(
                    Some(group),
                    affected_opt,
                    behavior,
                    &self.groups,
                    &self.dialers,
                );
                Ok(())
            }
            calibox_group::GroupKind::UrlTest | calibox_group::GroupKind::Fallback => {
                let changed = self
                    .groups
                    .fix_selection(group, name)
                    .map_err(|_| ControlError::Invalid)?;
                self.apply_group_switches(&changed);
                Ok(())
            }
            calibox_group::GroupKind::LoadBalance => Err(ControlError::Invalid),
        }
    }
    fn unselect(&self, group: &str) -> Result<(), ControlError> {
        let Some(kind) = self.groups.group_kind(group) else {
            if self.nodes.contains_key(group) || self.dialers.has_group(group) {
                return Err(ControlError::Invalid);
            }
            return Err(ControlError::NotFound);
        };
        if !kind.supports_fix() {
            return Err(ControlError::Invalid);
        }
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let changed = self
            .groups
            .unfix_selection(group)
            .map_err(|_| ControlError::Invalid)?;
        self.apply_group_switches(&changed);
        Ok(())
    }
    fn flush_fakeip(&self) -> Result<(), ControlError> {
        let flushed = self.dns.flush_mapping();
        match &self.dns.pool {
            Some(pool) => pool.flush().map_err(|_| ControlError::Internal),
            None if flushed => Ok(()),
            None => Err(ControlError::Unsupported),
        }
    }
    fn mitm_ca_pem(&self) -> Result<String, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let ca = mitm.ca().map_err(|_| ControlError::Internal)?;
        Ok(ca.ca_cert_pem().to_owned())
    }
    fn mitm_ca_info(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        serde_json::to_value(mitm.ca_info()).map_err(|_| ControlError::Internal)
    }
    fn mitm_ca_regenerate(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let info = mitm.regenerate_ca().map_err(|_| ControlError::Invalid)?;
        serde_json::to_value(info).map_err(|_| ControlError::Internal)
    }
    fn mitm_hosts(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let view = mitm.get_hosts().map_err(|_| ControlError::Internal)?;
        serde_json::to_value(view).map_err(|_| ControlError::Internal)
    }
    fn put_mitm_hosts(&self, body: Value) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let hosts: calibox_mitm::DynamicMitmHosts =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let view = mitm
            .set_dynamic_hosts(hosts)
            .map_err(|_| ControlError::Invalid)?;
        serde_json::to_value(view).map_err(|_| ControlError::Internal)
    }
    fn mitm_rules(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let rules = mitm.list_rules().map_err(|_| ControlError::Internal)?;
        Ok(json!({ "rules": rules }))
    }
    fn create_mitm_rule(&self, body: Value) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let req: calibox_mitm::CreateMitmRule =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let created = mitm.create_rule(req).map_err(|_| ControlError::Invalid)?;
        serde_json::to_value(created).map_err(|_| ControlError::Internal)
    }
    fn update_mitm_rule(&self, id: i64, body: Value) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let req: calibox_mitm::UpdateMitmRule =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let updated = mitm
            .update_rule(id, req)
            .map_err(|_| ControlError::Invalid)?
            .ok_or(ControlError::NotFound)?;
        serde_json::to_value(updated).map_err(|_| ControlError::Internal)
    }
    fn delete_mitm_rule(&self, id: i64) -> Result<(), ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let deleted = mitm.delete_rule(id).map_err(|_| ControlError::Internal)?;
        if !deleted {
            return Err(ControlError::NotFound);
        }
        Ok(())
    }
    fn route_slots(&self) -> Result<Value, ControlError> {
        let slots =
            calibox_route::extract_slots(&self.route_rules).map_err(|_| ControlError::Internal)?;
        Ok(json!({ "slots": slots }))
    }
    fn route_rules(&self) -> Result<Value, ControlError> {
        let slots =
            calibox_route::extract_slots(&self.route_rules).map_err(|_| ControlError::Internal)?;
        let rules = match &self.route_store {
            Some(store) => store.list_rules().map_err(|_| ControlError::Internal)?,
            None => Vec::new(),
        };
        let inactive = self.inactive_route_rules.lock().clone();
        let view = calibox_route::RouteRulesView {
            slots,
            rules,
            inactive,
        };
        serde_json::to_value(view).map_err(|_| ControlError::Internal)
    }
    fn create_route_rule(&self, body: Value) -> Result<Value, ControlError> {
        let store = self.route_store.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let req: calibox_route::CreateRouteRule =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let slots =
            calibox_route::extract_slots(&self.route_rules).map_err(|_| ControlError::Internal)?;
        let target_slot = req
            .slot
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(calibox_route::DEFAULT_SLOT);
        if !slots.iter().any(|s| s == target_slot) {
            return Err(ControlError::Invalid);
        }
        // Validate rule syntax & target outbound/group before persisting.
        let probe_router = self.probe_route_rule(&req.rule)?;
        for target in probe_router.targets() {
            self.groups
                .resolve(&target)
                .map_err(|_| ControlError::Invalid)?;
        }
        let created = store.create_rule(req).map_err(|_| ControlError::Invalid)?;
        if self.reload_router().is_err() {
            let _ = store.delete_rule(created.id);
            return Err(ControlError::Invalid);
        }
        serde_json::to_value(created).map_err(|_| ControlError::Internal)
    }
    fn update_route_rule(&self, id: i64, body: Value) -> Result<Value, ControlError> {
        let store = self.route_store.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let req: calibox_route::UpdateRouteRule =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let existing = store
            .get_rule(id)
            .map_err(|_| ControlError::Internal)?
            .ok_or(ControlError::NotFound)?;
        let slots =
            calibox_route::extract_slots(&self.route_rules).map_err(|_| ControlError::Internal)?;
        if let Some(ref next_slot) = req.slot
            && !slots.iter().any(|s| s == next_slot.trim())
        {
            return Err(ControlError::Invalid);
        }
        let candidate_rule = req.rule.as_deref().unwrap_or(&existing.rule).to_owned();
        let probe_router = self.probe_route_rule(&candidate_rule)?;
        for target in probe_router.targets() {
            self.groups
                .resolve(&target)
                .map_err(|_| ControlError::Invalid)?;
        }
        let updated = store
            .update_rule(id, req)
            .map_err(|_| ControlError::Invalid)?
            .ok_or(ControlError::NotFound)?;
        if let Err(error) = self.reload_router() {
            tracing::error!(%error, id, "route reload failed after rule update; restoring previous rule");
            if let Err(error) = store.restore_rule(&existing) {
                tracing::error!(%error, id, "failed to restore route rule after reload failure");
            }
            return Err(ControlError::Internal);
        }
        serde_json::to_value(updated).map_err(|_| ControlError::Internal)
    }
    fn delete_route_rule(&self, id: i64) -> Result<(), ControlError> {
        let store = self.route_store.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let existing = store
            .get_rule(id)
            .map_err(|_| ControlError::Internal)?
            .ok_or(ControlError::NotFound)?;
        let deleted = store.delete_rule(id).map_err(|_| ControlError::Internal)?;
        if !deleted {
            return Err(ControlError::NotFound);
        }
        if let Err(error) = self.reload_router() {
            tracing::error!(%error, id, "route reload failed after rule delete; restoring rule");
            if let Err(error) = store.restore_rule(&existing) {
                tracing::error!(%error, id, "failed to restore route rule after reload failure");
            }
            return Err(ControlError::Internal);
        }
        Ok(())
    }
    fn capture_status(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        serde_json::to_value(mitm.status()).map_err(|_| ControlError::Internal)
    }
    fn patch_capture_status(&self, patch: Value) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let fields = patch
            .as_object()
            .filter(|o| !o.is_empty())
            .ok_or(ControlError::Invalid)?;
        let mut next_capture = None;
        let mut next_mitm = None;
        let mut next_size = None;
        for (k, v) in fields {
            match k.as_str() {
                "capture_enabled" => {
                    next_capture = Some(v.as_bool().ok_or(ControlError::Invalid)?);
                }
                "mitm_enabled" => {
                    next_mitm = Some(v.as_bool().ok_or(ControlError::Invalid)?);
                }
                "max_connection_size" => {
                    let size = v.as_u64().ok_or(ControlError::Invalid)?;
                    if size > mitm.capture().limits().total {
                        return Err(ControlError::Invalid);
                    }
                    next_size = Some(size);
                }
                _ => return Err(ControlError::Invalid),
            }
        }
        if let Some(enabled) = next_mitm {
            mitm.set_mitm_enabled(enabled)
                .map_err(|_| ControlError::Internal)?;
        }
        if let Some(enabled) = next_capture {
            mitm.capture().set_enabled(enabled);
        }
        if let Some(size) = next_size {
            mitm.capture().set_max_connection_size(size);
        }
        self.pipeline.set_mitm_active(mitm.is_active());
        serde_json::to_value(mitm.status()).map_err(|_| ControlError::Internal)
    }
    fn capture_requests(
        &self,
        query: calibox_webapi::CaptureRequestsQuery,
    ) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let q = calibox_mitm::CaptureQuery {
            q: query.q,
            search: query.search,
            protocol: query.protocol,
            network: query.network,
            process: query.process,
            connection_id: query.connection_id,
            host: query.host,
            method: query.method,
            status: query.status,
            mitm: query.mitm,
            rewritten: query.rewritten,
            before_id: query.before_id,
            limit: query.limit,
        };
        let list = mitm.capture().list(&q);
        Ok(json!({ "requests": list }))
    }
    fn capture_request_detail(&self, id: u64) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let item = mitm.capture().get(id).ok_or(ControlError::NotFound)?;
        serde_json::to_value(item).map_err(|_| ControlError::Internal)
    }
    fn capture_request_frames(
        &self,
        id: u64,
        query: calibox_webapi::CaptureFramesQuery,
    ) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let (offset, limit) = (query.offset.unwrap_or(0), query.limit.unwrap_or(200));
        let page = mitm
            .capture()
            .list_frames(id, offset, limit)
            .ok_or(ControlError::NotFound)?;
        serde_json::to_value(page).map_err(|_| ControlError::Internal)
    }
    fn clear_capture_requests(&self) -> Result<(), ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        }
        mitm.capture().clear();
        Ok(())
    }
    fn subscribe_capture(&self) -> Result<tokio::sync::broadcast::Receiver<String>, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        Ok(mitm.capture().subscribe_json())
    }
}

fn parse_string_list(value: &Value) -> Result<Vec<String>, ControlError> {
    let arr = value.as_array().ok_or(ControlError::Invalid)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or(ControlError::Invalid)?.trim();
        if s.is_empty() {
            return Err(ControlError::Invalid);
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

pub(super) fn parse_config_patch(
    patch: &Value,
    current: Routing,
) -> Result<(Routing, crate::state::SavedRuntimeConfig, Option<bool>), ControlError> {
    let fields = patch
        .as_object()
        .filter(|o| !o.is_empty())
        .ok_or(ControlError::Invalid)?;
    let mut next = current;
    let mut saved = crate::state::SavedRuntimeConfig::default();
    let mut tun_wanted = None;
    for (key, value) in fields {
        match key.as_str() {
            "mode" => {
                let value = value
                    .as_str()
                    .ok_or(ControlError::Invalid)?
                    .to_ascii_lowercase();
                let mode = serde_json::from_value(Value::String(value))
                    .map_err(|_| ControlError::Invalid)?;
                next.mode = mode;
                saved.mode = Some(mode);
            }
            "mode-switch-behavior" => {
                let value = value
                    .as_str()
                    .ok_or(ControlError::Invalid)?
                    .to_ascii_lowercase();
                let behavior = serde_json::from_value(Value::String(value))
                    .map_err(|_| ControlError::Invalid)?;
                next.mode_switch_behavior = behavior;
                saved.mode_switch_behavior = Some(behavior);
            }
            "log-level" => {
                let value = value
                    .as_str()
                    .ok_or(ControlError::Invalid)?
                    .to_ascii_lowercase();
                let level: LogLevel = serde_json::from_value(Value::String(value))
                    .map_err(|_| ControlError::Invalid)?;
                next.log_level = level;
                saved.log_level = Some(level);
            }
            "find-process" => {
                let value = value
                    .as_str()
                    .ok_or(ControlError::Invalid)?
                    .to_ascii_lowercase();
                let process = serde_json::from_value(Value::String(value))
                    .map_err(|_| ControlError::Invalid)?;
                next.process = process;
                saved.find_process = Some(process);
            }
            "sniffing" => {
                let sniffing = value.as_bool().ok_or(ControlError::Invalid)?;
                next.sniffing = sniffing;
                saved.sniffing = Some(sniffing);
            }
            "unified-delay" => {
                let unified = value.as_bool().ok_or(ControlError::Invalid)?;
                next.unified_delay = unified;
                saved.unified_delay = Some(unified);
            }
            "allow-lan" => {
                saved.allow_lan = Some(value.as_bool().ok_or(ControlError::Invalid)?);
            }
            "persist-runtime-config" => {
                let persist = value.as_bool().ok_or(ControlError::Invalid)?;
                saved.persist_enabled = Some(persist);
            }
            "tun" => {
                let tun_obj = value
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .ok_or(ControlError::Invalid)?;
                let mut tun_patch = crate::state::TunRuntimePatch::default();
                for (tk, tv) in tun_obj {
                    match tk.as_str() {
                        "enable" => {
                            tun_wanted = Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "stack" => {
                            let s = tv
                                .as_str()
                                .ok_or(ControlError::Invalid)?
                                .to_ascii_lowercase();
                            tun_patch.stack = Some(
                                serde_json::from_value(Value::String(s))
                                    .map_err(|_| ControlError::Invalid)?,
                            );
                        }
                        "mtu" => {
                            let n = tv.as_u64().ok_or(ControlError::Invalid)?;
                            let mtu = u16::try_from(n).map_err(|_| ControlError::Invalid)?;
                            if mtu < 576 {
                                return Err(ControlError::Invalid);
                            }
                            tun_patch.mtu = Some(mtu);
                        }
                        "auto-route" => {
                            tun_patch.auto_route = Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "linux" => {
                            let linux = tv
                                .as_object()
                                .filter(|o| !o.is_empty())
                                .ok_or(ControlError::Invalid)?;
                            for (key, value) in linux {
                                if key != "auto-redirect" {
                                    return Err(ControlError::Invalid);
                                }
                                tun_patch.auto_redirect =
                                    Some(value.as_bool().ok_or(ControlError::Invalid)?);
                            }
                        }
                        "strict-route" => {
                            tun_patch.strict_route =
                                Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "endpoint-independent-nat" | "fullcone" => {
                            tun_patch.endpoint_independent_nat =
                                Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "forward-icmp" => {
                            tun_patch.forward_icmp = Some(
                                serde_json::from_value(tv.clone())
                                    .map_err(|_| ControlError::Invalid)?,
                            );
                        }
                        _ => return Err(ControlError::Invalid),
                    }
                }
                if !tun_patch.is_empty() {
                    saved.tun_patch = Some(tun_patch);
                }
            }
            "dns" => {
                let dns_obj = value
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .ok_or(ControlError::Invalid)?;
                let mut dns_patch = crate::state::DnsRuntimePatch::default();
                for (dk, dv) in dns_obj {
                    match dk.as_str() {
                        "enable" => {
                            dns_patch.enable = Some(dv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "ipv6" => {
                            dns_patch.ipv6 = Some(dv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "mode" => {
                            let m = dv
                                .as_str()
                                .ok_or(ControlError::Invalid)?
                                .trim()
                                .to_ascii_lowercase();
                            if !matches!(m.as_str(), "fake-ip" | "redir-host") {
                                return Err(ControlError::Invalid);
                            }
                            dns_patch.mode = Some(m);
                        }
                        "prefer" => {
                            let p = dv
                                .as_str()
                                .ok_or(ControlError::Invalid)?
                                .trim()
                                .to_ascii_lowercase();
                            dns_patch.prefer = Some(
                                serde_json::from_value(Value::String(p))
                                    .map_err(|_| ControlError::Invalid)?,
                            );
                        }
                        "dns-hijack" | "hijack-dns" => {
                            dns_patch.dns_hijack = Some(dv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "ns" => dns_patch.ns = Some(parse_string_list(dv)?),
                        "base-ns" => dns_patch.base_ns = Some(parse_string_list(dv)?),
                        "proxy-ns" => dns_patch.proxy_ns = Some(parse_string_list(dv)?),
                        "update-ns" => dns_patch.update_ns = Some(parse_string_list(dv)?),
                        "cache" => {
                            let cache_obj = dv
                                .as_object()
                                .filter(|o| !o.is_empty())
                                .ok_or(ControlError::Invalid)?;
                            for (ck, cv) in cache_obj {
                                match ck.as_str() {
                                    "algorithm" => {
                                        let a = cv
                                            .as_str()
                                            .ok_or(ControlError::Invalid)?
                                            .trim()
                                            .to_ascii_lowercase();
                                        dns_patch.cache_algorithm = Some(
                                            serde_json::from_value(Value::String(a))
                                                .map_err(|_| ControlError::Invalid)?,
                                        );
                                    }
                                    _ => return Err(ControlError::Invalid),
                                }
                            }
                        }
                        "fake-ip" => {
                            let fi_obj = dv
                                .as_object()
                                .filter(|o| !o.is_empty())
                                .ok_or(ControlError::Invalid)?;
                            for (fk, fv) in fi_obj {
                                match fk.as_str() {
                                    "ipv4-range" => {
                                        let list = parse_string_list(fv)?;
                                        let _: calibox_dns::FakeIp =
                                            serde_json::from_value(json!({ "ipv4-range": list }))
                                                .map_err(|_| ControlError::Invalid)?;
                                        dns_patch.fake_ip_v4 = Some(list);
                                    }
                                    "ipv6-range" => {
                                        let list = parse_string_list(fv)?;
                                        let _: calibox_dns::FakeIp =
                                            serde_json::from_value(json!({ "ipv6-range": list }))
                                                .map_err(|_| ControlError::Invalid)?;
                                        dns_patch.fake_ip_v6 = Some(list);
                                    }
                                    "mode" => {
                                        let m = fv
                                            .as_str()
                                            .ok_or(ControlError::Invalid)?
                                            .trim()
                                            .to_ascii_lowercase();
                                        dns_patch.fake_ip_mode = Some(
                                            serde_json::from_value(Value::String(m))
                                                .map_err(|_| ControlError::Invalid)?,
                                        );
                                    }
                                    _ => return Err(ControlError::Invalid),
                                }
                            }
                        }
                        _ => return Err(ControlError::Invalid),
                    }
                }
                if !dns_patch.is_empty() {
                    saved.dns_patch = Some(dns_patch);
                }
            }
            "stats" => {
                let stats_obj = value
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .ok_or(ControlError::Invalid)?;
                for (sk, sv) in stats_obj {
                    let flag = sv.as_bool().ok_or(ControlError::Invalid)?;
                    match sk.as_str() {
                        "persist" => saved.stats_persist = Some(flag),
                        "users" => saved.stats_users = Some(flag),
                        "connections" => saved.stats_connections = Some(flag),
                        "apps" => saved.stats_apps = Some(flag),
                        "history" => saved.stats_history = Some(flag),
                        _ => return Err(ControlError::Invalid),
                    }
                }
            }
            _ => return Err(ControlError::Invalid),
        }
    }
    Ok((next, saved, tun_wanted))
}
