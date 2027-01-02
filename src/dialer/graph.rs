use super::{
    Choices, DIRECT, Dialers, Entry, Graph, MAX_DEPTH, NEXT_ENTRY_ID, handler::DisabledHandler,
};
use anyhow::{Context, Result, ensure};
use calibox_config::Node;
use calibox_group::Groups;
use calibox_transport::Handler;
use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, atomic::Ordering},
};

impl Dialers {
    pub(super) fn check_member_for_group(&self, group_name: &str, member: &str) -> Result<()> {
        let is_proxy = self.nodes.contains_key(member);
        let has_dialer = is_proxy || self.has_direct_handler(member);
        for node in self
            .nodes
            .values()
            .filter(|n| n.dialer_proxy.as_deref() == Some(group_name))
        {
            if node.runs_over_udp() && is_proxy {
                ensure!(
                    self.nodes[member].udp_enabled(),
                    "{} requires UDP from dialer {member}",
                    node.name
                );
            }
            if has_dialer && node.hop_ports().is_some() {
                anyhow::bail!("HY2 port hopping needs a direct UDP socket");
            }
            if member != DIRECT && node.uses_external_sip003_transport() {
                anyhow::bail!("external SIP003 plugin does not support dialer-proxy");
            }
        }
        Ok(())
    }

    pub(super) fn reconcile_group_selections(
        &self,
        choices: &mut Choices,
        non_hidden_groups: &[String],
        selectors: &Groups,
    ) -> Result<()> {
        for group_name in non_hidden_groups {
            let selected = &choices.members[group_name];
            if let Err(err) = self.check_member_for_group(group_name, selected)
                && let Some(fallback) = self.groups[group_name]
                    .iter()
                    .find(|candidate| self.check_member_for_group(group_name, candidate).is_ok())
                    .cloned()
            {
                tracing::warn!(
                    group = %group_name,
                    selected = %selected,
                    fallback = %fallback,
                    %err,
                    "ignoring incompatible persisted dialer group selection"
                );
                choices.members.insert(group_name.clone(), fallback.clone());
                selectors.select(group_name, &fallback)?;
            }
        }
        Ok(())
    }

    fn via_proxy<'a>(&self, choices: &'a Choices, node: &'a Node) -> Option<&'a str> {
        let via = choices.via(node)?;
        (!self.direct_names.contains(via)).then_some(via)
    }

    // Validate even unselected group members in configured paths. API allowlists
    // are permissions, not graph edges, and are checked at the time of selection.
    pub(super) fn check_defaults(&self) -> Result<()> {
        let mut ready: HashSet<&str> = HashSet::new();
        for _ in 0..MAX_DEPTH {
            let next: Vec<_> = self
                .nodes
                .values()
                .filter(|node| {
                    if ready.contains(node.name.as_str()) {
                        return false;
                    }
                    match node.dialer_proxy.as_deref() {
                        None => true,
                        Some(via) => match self.groups.get(via) {
                            Some(members) => members.iter().all(|m| {
                                self.direct_names.contains(m.as_str()) || ready.contains(m.as_str())
                            }),
                            None => self.direct_names.contains(via) || ready.contains(via),
                        },
                    }
                })
                .map(|node| node.name.as_str())
                .collect();
            if next.is_empty() {
                break;
            }
            ready.extend(next);
        }
        if let Some(name) = self.nodes.keys().find(|n| !ready.contains(n.as_str())) {
            anyhow::bail!("dialer cycle or chain longer than {MAX_DEPTH} nodes at {name}");
        }
        Ok(())
    }

    // Walk towards the physical socket, then build from the outside in. Reuse an
    // existing pool only when its entire upstream path has the same identity.
    pub(super) fn build(&self, choices: Choices) -> Result<Graph> {
        let old = self.graph.read().clone();
        let mut entries = BTreeMap::<String, Arc<Entry>>::new();
        for name in self.nodes.keys() {
            let mut path = Vec::new();
            let mut next = Some(name.as_str());
            while let Some(cur) = next {
                if entries.contains_key(cur) {
                    break;
                }
                ensure!(!path.contains(&cur), "dialer cycle at {cur}");
                ensure!(
                    path.len() < MAX_DEPTH,
                    "dialer chain exceeds {MAX_DEPTH} nodes"
                );
                path.push(cur);
                next = self.via_proxy(&choices, &self.nodes[cur]);
            }
            while let Some(current) = path.pop() {
                let node = &self.nodes[current];
                let via = self.via_proxy(&choices, node);
                let direct_via = choices.via(node).filter(|v| self.has_direct_handler(v));
                let effective_via = via.or(direct_via);
                let parent = via.and_then(|v| entries.get(v));
                let depth = parent.map_or(1, |p| p.depth + 1);
                ensure!(depth <= MAX_DEPTH, "dialer chain exceeds {MAX_DEPTH} nodes");
                if let Some(previous) = old.entries.get(current)
                    && previous.via.as_deref() == effective_via
                    && parent.is_none_or(|p| {
                        via.and_then(|v| old.entries.get(v))
                            .is_some_and(|old| Arc::ptr_eq(p, old))
                    })
                {
                    entries.insert(current.into(), previous.clone());
                    continue;
                }
                if node.uses_adtp_transport() {
                    ensure!(
                        via.is_none() && direct_via.is_none(),
                        "ADTP outbound {current} cannot use dialer-proxy"
                    );
                }
                if node.runs_over_udp()
                    && let Some(via_name) = via
                {
                    ensure!(
                        self.nodes[via_name].udp_enabled(),
                        "{current} requires UDP from dialer {via_name}"
                    );
                }
                let dialer = parent
                    .map(|p| calibox_transport::Dialer::new(p.handler.clone()))
                    .or_else(|| {
                        direct_via.and_then(|name| {
                            self.direct_handler(name)
                                .map(calibox_transport::Dialer::new)
                        })
                    });
                let mut handler: Arc<dyn Handler> = if let Some(reason) = node.disabled_reason() {
                    Arc::new(DisabledHandler {
                        name: current.to_owned(),
                        reason: reason.to_owned(),
                    })
                } else {
                    calibox_outbound::build_with_perf(
                        node,
                        dialer,
                        self.resolver.clone(),
                        self.perf,
                    )
                    .with_context(|| format!("building outbound {current}"))?
                };
                // Here, so that it also counts as a hop of other nodes.
                if let Some(limit) = self.limit(current) {
                    handler = limit.outbound(handler);
                }
                entries.insert(
                    current.into(),
                    Arc::new(Entry {
                        id: NEXT_ENTRY_ID.fetch_add(1, Ordering::Relaxed),
                        handler,
                        via: effective_via.map(Into::into),
                        depth,
                    }),
                );
            }
        }
        Ok(Graph { choices, entries })
    }

    pub(super) fn allowed(&self, node: &Node) -> impl Iterator<Item = (&String, &Vec<String>)> {
        self.groups.iter().filter(move |(group, _)| {
            node.allowed_dialer_group
                .as_ref()
                .is_none_or(|list| list.contains(group))
        })
    }

    pub(super) fn is_locked(&self, node: &Node) -> bool {
        node.uses_adtp_transport()
            || node
                .allowed_dialer_group
                .as_ref()
                .is_some_and(Vec::is_empty)
            || (node.hop_ports().is_some() && !self.has_any_direct_handler())
    }

    fn is_compatible_hop(&self, node: &Node, candidate: &str) -> bool {
        if candidate == node.name {
            return false;
        }
        let is_proxy = self.nodes.contains_key(candidate);
        let has_dialer = is_proxy || self.has_direct_handler(candidate);
        if node.runs_over_udp() && is_proxy && !self.nodes[candidate].udp_enabled() {
            return false;
        }
        if has_dialer && node.hop_ports().is_some() {
            return false;
        }
        if candidate != DIRECT && node.uses_external_sip003_transport() {
            return false;
        }
        true
    }

    pub(super) fn candidates(&self, node: &Node) -> Vec<String> {
        if self.is_locked(node) {
            return Vec::new();
        }
        if node.allowed_dialer_group.is_some() {
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for (_, list) in self.allowed(node) {
                for member in list {
                    if self.is_compatible_hop(node, member) && seen.insert(member.clone()) {
                        out.push(member.clone());
                    }
                }
            }
            return out;
        }
        let mut out = Vec::new();
        if self.direct_names.contains(DIRECT) && self.is_compatible_hop(node, DIRECT) {
            out.push(DIRECT.to_owned());
        }
        for name in self.direct_handler_names() {
            if name != DIRECT && self.is_compatible_hop(node, name) {
                out.push(name.clone());
            }
        }
        for name in self.nodes.keys() {
            if self.is_compatible_hop(node, name) {
                out.push(name.clone());
            }
        }
        out
    }

    pub(super) fn is_allowed_override(&self, node: &Node, value: &str) -> bool {
        if node.uses_adtp_transport() {
            return false;
        }
        match &node.allowed_dialer_group {
            Some(allowed_groups) => self
                .groups
                .iter()
                .filter(|(group, _)| allowed_groups.contains(group))
                .any(|(group, list)| group == value || list.iter().any(|member| member == value)),
            None => {
                self.groups.contains_key(value)
                    || self.direct_names.contains(value)
                    || (value != node.name && self.nodes.contains_key(value))
            }
        }
    }
}
