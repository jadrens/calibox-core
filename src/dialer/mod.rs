//! A switch publishes one immutable handler graph. No forwarding lock spans an await.
mod graph;
mod handler;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use calibox_config::{Config, Node};
use calibox_group::{Group, Groups, SwitchBehavior};
use calibox_transport::Handler;
use calibox_webapi::ControlError;
use handler::{DirectDialer, Outbound};
use parking_lot::RwLock;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, atomic::AtomicU64},
};

const DIRECT: &str = "DIRECT";
// Each nested Handler adds stack to every poll, including on Android worker threads.
const MAX_DEPTH: usize = 16;

// Hidden dialers live outside the router's namespace, including the synthetic GLOBAL.
pub(crate) fn selectors(cfg: &Config) -> Result<Vec<Group>> {
    let mut names: HashSet<_> = cfg.outbounds.iter().map(|n| n.name.as_str()).collect();
    names.extend([DIRECT, "REJECT"]);
    let mut selectors = Vec::new();
    for group in &cfg.groups {
        ensure!(
            !group.name.trim().is_empty() && names.insert(&group.name),
            "invalid or duplicate group {}",
            group.name
        );
        let mut selector = group.clone();
        if group.kind == "dialer" {
            ensure!(group.name != "GLOBAL", "GLOBAL cannot be a dialer group");
            ensure!(
                !group.has_non_dialer_options(),
                "dialer group {} only supports enable-hidden and switch-behavior",
                group.name
            );
            if group.hidden.unwrap_or(true) {
                continue;
            }
            selector.kind = "select".into();
            selector.hidden = None;
        }
        selectors.push(selector);
    }
    Ok(selectors)
}

static NEXT_ENTRY_ID: AtomicU64 = AtomicU64::new(1);

struct Entry {
    id: u64,
    handler: Arc<dyn Handler>,
    via: Option<String>,
    depth: usize,
}

#[derive(Default, Clone)]
struct Choices {
    members: BTreeMap<String, String>,
    overrides: BTreeMap<String, String>,
}

impl Choices {
    fn selected<'a>(&'a self, node: &'a Node) -> Option<&'a str> {
        self.overrides
            .get(&node.name)
            .map(String::as_str)
            .or(node.dialer_proxy.as_deref())
    }
    fn via<'a>(&'a self, node: &'a Node) -> Option<&'a str> {
        let selected = self.selected(node)?;
        Some(self.members.get(selected).map_or(selected, String::as_str))
    }
}

#[derive(Default)]
struct Graph {
    choices: Choices,
    entries: BTreeMap<String, Arc<Entry>>,
}

pub(crate) struct Dialers {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    store: Option<Arc<crate::state::SelectStore>>,
    perf: calibox_config::ResolvedPerf,
    direct_names: HashSet<String>,
    direct_handlers: BTreeMap<String, Arc<DirectDialer>>,
    direct_lab_handlers: BTreeMap<String, Arc<calibox_outbound::DirectLabDialer>>,
    nodes: BTreeMap<String, Node>,
    groups: BTreeMap<String, Vec<String>>,
    group_behaviors: BTreeMap<String, SwitchBehavior>,
    graph: RwLock<Arc<Graph>>,
}

impl Dialers {
    pub(crate) fn new(
        cfg: &Config,
        selectors: &Groups,
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
        store: Option<Arc<crate::state::SelectStore>>,
    ) -> Result<Arc<Self>> {
        let mut direct_names = HashSet::from([DIRECT.to_owned()]);
        let mut direct_handlers = BTreeMap::new();
        let mut direct_lab_handlers = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        let mut state_dirs = HashSet::new();
        for node in &cfg.outbounds {
            match node.kind.as_str() {
                "direct" => {
                    ensure!(
                        node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                        "direct outbound {} cannot configure dialer-proxy or allowed-dialer-group",
                        node.name
                    );
                    let direct_options: calibox_outbound::DirectOptions = node.decode()?;
                    direct_options.validate()?;
                    let bind = calibox_outbound::node_bind_options(node);
                    if let Some(iface) = bind.interface.as_deref() {
                        calibox_transport::net::validate_interface_name(iface)?;
                    }
                    direct_names.insert(node.name.clone());
                    direct_lab_handlers.remove(&node.name);
                    direct_handlers.insert(
                        node.name.clone(),
                        Arc::new(
                            DirectDialer::new(resolver.clone(), direct_options, bind)
                                .with_name(&node.name),
                        ),
                    );
                }
                "direct-lab" => {
                    ensure!(
                        node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                        "direct-lab outbound {} cannot configure dialer-proxy or allowed-dialer-group",
                        node.name
                    );
                    let lab_options: calibox_outbound::DirectLabOptions = node.decode()?;
                    lab_options.validate()?;
                    let bind = calibox_outbound::node_bind_options(node);
                    if let Some(iface) = bind.interface.as_deref() {
                        calibox_transport::net::validate_interface_name(iface)?;
                    }
                    direct_names.insert(node.name.clone());
                    direct_handlers.remove(&node.name);
                    direct_lab_handlers.insert(
                        node.name.clone(),
                        Arc::new(
                            calibox_outbound::DirectLabDialer::new(
                                resolver.clone(),
                                lab_options,
                                bind,
                            )
                            .with_name(&node.name),
                        ),
                    );
                }
                "reject" => {
                    ensure!(
                        node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                        "reject outbound {} cannot configure dialer-proxy or allowed-dialer-group",
                        node.name
                    );
                    let _: calibox_outbound::RejectOptions = node.decode()?;
                    direct_names.remove(&node.name);
                    direct_handlers.remove(&node.name);
                    direct_lab_handlers.remove(&node.name);
                }
                _ => {
                    direct_names.remove(&node.name);
                    direct_handlers.remove(&node.name);
                    direct_lab_handlers.remove(&node.name);
                    let mut node = node.clone();
                    if node.kind == "tailscale" {
                        let dir = node.resolve_state_dir(cfg.config.data_dir.as_deref())?;
                        ensure!(
                            state_dirs.insert(dir),
                            "Tailscale outbound {} needs a state-dir of its own",
                            node.name
                        );
                    }
                    nodes.insert(node.name.clone(), node);
                }
            }
        }
        let is_node = |name: &str| direct_names.contains(name) || nodes.contains_key(name);
        let mut groups = BTreeMap::new();
        let mut group_behaviors = BTreeMap::new();
        let mut non_hidden_groups = Vec::new();
        let mut choices = Choices::default();
        for group in cfg.groups.iter().filter(|g| g.kind == "dialer") {
            let first = group.proxies.first().context("empty dialer group")?;
            for member in &group.proxies {
                ensure!(
                    is_node(member),
                    "unknown dialer member {member} in {}",
                    group.name
                );
            }
            let member = if group.hidden.unwrap_or(true) {
                first.clone()
            } else {
                non_hidden_groups.push(group.name.clone());
                selectors.resolve(&group.name)?
            };
            choices.members.insert(group.name.clone(), member);
            group_behaviors.insert(group.name.clone(), group.switch_behavior);
            groups.insert(group.name.clone(), group.proxies.clone());
        }
        for node in nodes.values() {
            if node.uses_adtp_transport() {
                ensure!(
                    node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                    "ADTP outbound {} cannot configure dialer-proxy or allowed-dialer-group",
                    node.name
                );
            }
            if let Some(name) = &node.dialer_proxy {
                ensure!(
                    is_node(name) || groups.contains_key(name),
                    "invalid dialer-proxy {name} for {}",
                    node.name
                );
            }
            if let Some(allowed) = &node.allowed_dialer_group {
                for name in allowed {
                    ensure!(
                        groups.contains_key(name),
                        "invalid allowed-dialer-group {name} for {}",
                        node.name
                    );
                }
            }
        }
        let perf = cfg.perf.resolve();
        let mut this = Self {
            resolver,
            store,
            perf,
            direct_names,
            direct_handlers,
            direct_lab_handlers,
            nodes,
            groups,
            group_behaviors,
            graph: RwLock::default(),
        };
        this.check_defaults()?;
        this.reconcile_group_selections(&mut choices, &non_hidden_groups, selectors)?;
        let mut graph = None;
        if let Some(store) = &this.store {
            let saved = store.load_dialer_overrides()?;
            if !saved.is_empty() {
                let allowed: Vec<(String, String)> = saved
                    .into_iter()
                    .filter(|(name, choice)| {
                        this.nodes
                            .get(name)
                            .is_some_and(|node| this.is_allowed_override(node, choice))
                    })
                    .collect();
                if !allowed.is_empty() {
                    let mut with_overrides = choices.clone();
                    for (name, choice) in &allowed {
                        with_overrides
                            .overrides
                            .insert(name.clone(), choice.clone());
                    }
                    match this.build(with_overrides) {
                        Ok(built) => graph = Some(built),
                        Err(_) => {
                            let mut accepted = choices.clone();
                            for (name, choice) in allowed {
                                let mut candidate = accepted.clone();
                                candidate.overrides.insert(name.clone(), choice.clone());
                                match this.build(candidate.clone()) {
                                    Ok(built) => {
                                        accepted = candidate;
                                        graph = Some(built);
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            node = %name,
                                            choice = %choice,
                                            %err,
                                            "ignoring incompatible persisted dialer override"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let graph = match graph {
            Some(built) => built,
            None => this.build(choices)?,
        };
        *this.graph.get_mut() = Arc::new(graph);
        Ok(Arc::new(this))
    }

    pub(crate) fn snapshot(&self, name: Option<&str>) -> Result<Value, ControlError> {
        let graph = self.graph.read().clone();
        let choices = &graph.choices;
        let describe = |node: &Node| {
            let groups: Vec<_> = self
                .allowed(node)
                .map(|(name, all)| json!({"name":name,"all":all,"now":choices.members[name]}))
                .collect();
            json!({
                "name": node.name,
                "default": node.dialer_proxy.as_deref().unwrap_or(DIRECT),
                "override": choices.overrides.get(&node.name),
                "selected": choices.selected(node).unwrap_or(DIRECT),
                "now": choices.via(node).unwrap_or(DIRECT),
                "groups": groups,
                "locked": self.is_locked(node),
                "candidates": self.candidates(node),
            })
        };
        if let Some(name) = name {
            return self
                .nodes
                .get(name)
                .map(describe)
                .ok_or(ControlError::NotFound);
        }
        let dialers: BTreeMap<_, _> = self
            .nodes
            .iter()
            .map(|(name, node)| (name, describe(node)))
            .collect();
        Ok(json!({"dialers":dialers}))
    }

    fn diff_changed_entries(old: &Graph, next: &Graph) -> HashSet<String> {
        let mut changed = HashSet::new();
        for (name, new_entry) in &next.entries {
            if old
                .entries
                .get(name)
                .is_none_or(|prev| prev.id != new_entry.id)
            {
                changed.insert(name.clone());
            }
        }
        for name in old.entries.keys() {
            if !next.entries.contains_key(name) {
                changed.insert(name.clone());
            }
        }
        changed
    }

    // Engine serializes all writers (including reload and ordinary group selection)
    // with Runtime::operation. Readers continue using the last successful graph.
    pub(crate) fn change(
        &self,
        name: &str,
        choice: Option<&str>,
    ) -> Result<HashSet<String>, ControlError> {
        let node = self.nodes.get(name).ok_or(ControlError::NotFound)?;
        let mut choices = self.graph.read().choices.clone();
        if let Some(value) = choice {
            if !self.is_allowed_override(node, value) {
                return Err(ControlError::Invalid);
            }
            choices.overrides.insert(name.into(), value.into());
        } else {
            choices.overrides.remove(name);
        }
        let graph = self
            .build(choices)
            .map_err(|_| ControlError::InvalidDialer)?;
        if let Some(store) = &self.store {
            store
                .set_dialer_override(name, choice)
                .map_err(|_| ControlError::Internal)?;
        }
        let mut guard = self.graph.write();
        let changed = Self::diff_changed_entries(&guard, &graph);
        *guard = Arc::new(graph);
        Ok(changed)
    }

    pub(crate) fn select(
        &self,
        selectors: &Groups,
        group: &str,
        member: &str,
    ) -> Result<HashSet<String>, ControlError> {
        let graph = if self.groups.contains_key(group) {
            let mut choices = self.graph.read().choices.clone();
            choices.members.insert(group.into(), member.into());
            Some(
                self.build(choices)
                    .map_err(|_| ControlError::InvalidDialer)?,
            )
        } else {
            None
        };
        if let Some(store) = &self.store {
            store
                .set_group_selection(group, member)
                .map_err(|_| ControlError::Internal)?;
        }
        selectors
            .select(group, member)
            .map_err(|_| ControlError::Internal)?;
        if let Some(graph) = graph {
            let mut guard = self.graph.write();
            let changed = Self::diff_changed_entries(&guard, &graph);
            *guard = Arc::new(graph);
            Ok(changed)
        } else {
            Ok(HashSet::new())
        }
    }

    pub(crate) fn has_group(&self, name: &str) -> bool {
        self.groups.contains_key(name)
    }

    pub(crate) fn entry_id(&self, name: &str) -> Option<u64> {
        self.graph.read().entries.get(name).map(|entry| entry.id)
    }

    pub(crate) fn group_behavior(&self, name: &str) -> Option<SwitchBehavior> {
        self.group_behaviors.get(name).copied()
    }

    /// Resolve the effective `SwitchBehavior` for `set_dialer(name, choice)` by checking
    /// any dialer group referenced by `choice`, the outbound's current selection, its
    /// configured `dialer-proxy`, or its `allowed-dialer-group` (including hidden dialer groups).
    pub(crate) fn behavior_for_change(&self, name: &str, choice: Option<&str>) -> SwitchBehavior {
        if let Some(c) = choice
            && let Some(behavior) = self.group_behavior(c)
        {
            return behavior;
        }
        let Some(node) = self.nodes.get(name) else {
            return SwitchBehavior::ResetConn;
        };
        {
            let graph = self.graph.read();
            if let Some(prev_selected) = graph.choices.selected(node)
                && let Some(behavior) = self.group_behavior(prev_selected)
            {
                return behavior;
            }
        }
        if let Some(dp) = node.dialer_proxy.as_deref()
            && let Some(behavior) = self.group_behavior(dp)
        {
            return behavior;
        }
        if let Some(allowed) = &node.allowed_dialer_group {
            if let Some(c) = choice
                && let Some(group) = allowed.iter().find(|g| {
                    self.groups
                        .get(*g)
                        .is_some_and(|members| members.iter().any(|m| m == c))
                })
                && let Some(behavior) = self.group_behavior(group)
            {
                return behavior;
            }
            if allowed.len() == 1
                && let Some(behavior) = self.group_behavior(&allowed[0])
            {
                return behavior;
            }
        }
        SwitchBehavior::ResetConn
    }

    pub(crate) fn handler(self: &Arc<Self>, name: &str) -> Arc<dyn Handler> {
        Arc::new(Outbound {
            name: name.into(),
            dialers: self.clone(),
        })
    }

    pub(super) fn has_direct_handler(&self, name: &str) -> bool {
        self.direct_handlers.contains_key(name) || self.direct_lab_handlers.contains_key(name)
    }

    pub(super) fn direct_handler(&self, name: &str) -> Option<Arc<dyn Handler>> {
        self.direct_handlers
            .get(name)
            .map(|h| h.clone() as Arc<dyn Handler>)
            .or_else(|| {
                self.direct_lab_handlers
                    .get(name)
                    .map(|h| h.clone() as Arc<dyn Handler>)
            })
    }

    pub(super) fn has_any_direct_handler(&self) -> bool {
        !self.direct_handlers.is_empty() || !self.direct_lab_handlers.is_empty()
    }

    pub(super) fn direct_handler_names(&self) -> impl Iterator<Item = &String> {
        self.direct_handlers
            .keys()
            .chain(self.direct_lab_handlers.keys())
    }

    pub(crate) fn on_network_changed(&self) {
        let graph = self.graph.read().clone();
        for entry in graph.entries.values() {
            entry.handler.on_network_changed();
        }
    }
}
