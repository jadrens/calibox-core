//! A switch publishes one immutable handler graph. No forwarding lock spans an await.
use anyhow::{Context, Result, ensure};
use calibox_config::{Config, Node};
use calibox_group::{Group, Groups, SwitchBehavior};
use calibox_transport::{Flow, Handler, Stream, udp::Association};
use calibox_webapi::ControlError;
use parking_lot::RwLock;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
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
            if group.hidden.unwrap_or(true) {
                continue;
            }
            selector.kind = "select".into();
            selector.hidden = None;
        } else {
            ensure!(group.hidden.is_none(), "hidden requires a dialer group");
        }
        selectors.push(selector);
    }
    Ok(selectors)
}

static NEXT_ENTRY_ID: AtomicU64 = AtomicU64::new(1);

struct DisabledHandler {
    name: String,
    reason: String,
}

#[async_trait::async_trait]
impl Handler for DisabledHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        anyhow::bail!("outbound '{}' disabled (unprivileged): {}", self.name, self.reason)
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
        anyhow::bail!("outbound '{}' disabled (unprivileged): {}", self.name, self.reason)
    }
}

struct Entry {
    id: u64,
    handler: Arc<dyn Handler>,
    via: Option<String>,
    depth: usize,
}

struct DirectDialer {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    options: calibox_outbound::DirectOptions,
    happy_eyeballs: Option<calibox_transport::net::HappyEyeballs>,
    bind: calibox_transport::net::BindOptions,
}

impl DirectDialer {
    fn new(
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
        options: calibox_outbound::DirectOptions,
        bind: calibox_transport::net::BindOptions,
    ) -> Self {
        let happy_eyeballs = options.happy_eyeballs();
        Self {
            resolver,
            options,
            happy_eyeballs,
            bind,
        }
    }
}

#[async_trait::async_trait]
impl Handler for DirectDialer {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addresses = calibox_transport::net::resolve_host(
            &flow.host,
            flow.port,
            self.resolver.as_deref(),
        )
        .await?;
        Ok(Box::new(
            calibox_transport::net::connect_addresses_with_bind(
                addresses.as_slice(),
                self.options.tfo,
                self.happy_eyeballs.as_ref(),
                &self.bind,
            )
            .await?,
        ))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let addresses = calibox_transport::net::resolve_host(
            &flow.host,
            flow.port,
            self.resolver.as_deref(),
        )
        .await?;
        let addresses = self.bind.filter_addresses(&addresses)?;
        let ordered = if let Some(he) = &self.happy_eyeballs {
            calibox_transport::net::interleave_addresses(
                &addresses,
                he.prioritize_ipv6,
                he.interleave,
            )
        } else {
            addresses
        };
        let mut last_err = None;
        for addr in ordered {
            let bind_opts = &self.bind;
            let attempt = async {
                let std_sock =
                    calibox_transport::net::udp_socket_with_bind(addr.is_ipv4(), bind_opts)?;
                let socket = tokio::net::UdpSocket::from_std(std_sock)?;
                socket.connect(addr).await?;
                Ok::<_, anyhow::Error>(socket)
            };
            match attempt.await {
                Ok(socket) => return Ok(Some(Box::new(calibox_transport::udp::Connected(socket)))),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no address resolved")))
    }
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
        let mut nodes = BTreeMap::new();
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
                    direct_handlers.insert(
                        node.name.clone(),
                        Arc::new(DirectDialer::new(resolver.clone(), direct_options, bind)),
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
                }
                _ => {
                    direct_names.remove(&node.name);
                    direct_handlers.remove(&node.name);
                    nodes.insert(node.name.clone(), node.clone());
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
                        with_overrides.overrides.insert(name.clone(), choice.clone());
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

    fn check_member_for_group(&self, group_name: &str, member: &str) -> Result<()> {
        let is_proxy = self.nodes.contains_key(member);
        let has_dialer = is_proxy || self.direct_handlers.contains_key(member);
        for node in self
            .nodes
            .values()
            .filter(|n| n.dialer_proxy.as_deref() == Some(group_name))
        {
            if node.kind == "hy2" && is_proxy {
                ensure!(
                    self.nodes[member].udp_enabled(),
                    "HY2 requires UDP from dialer {member}"
                );
            }
            if has_dialer && node.kind == "hy2" && node.option("ports").is_some() {
                anyhow::bail!("HY2 port hopping needs a direct UDP socket");
            }
            if member != DIRECT && node.uses_external_sip003_transport() {
                anyhow::bail!("external SIP003 plugin does not support dialer-proxy");
            }
        }
        Ok(())
    }

    fn reconcile_group_selections(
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
    fn check_defaults(&self) -> Result<()> {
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
    fn build(&self, choices: Choices) -> Result<Graph> {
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
                let direct_via = choices
                    .via(node)
                    .filter(|v| self.direct_handlers.contains_key(*v));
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
                if node.kind == "hy2"
                    && let Some(via_name) = via
                {
                    ensure!(
                        self.nodes[via_name].udp_enabled(),
                        "HY2 requires UDP from dialer {via_name}"
                    );
                }
                let dialer = parent
                    .map(|p| calibox_transport::Dialer::new(p.handler.clone()))
                    .or_else(|| {
                        direct_via.map(|name| {
                            calibox_transport::Dialer::new(self.direct_handlers[name].clone())
                        })
                    });
                let handler: Arc<dyn Handler> = if let Some(reason) = node.disabled_reason() {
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

    fn allowed(&self, node: &Node) -> impl Iterator<Item = (&String, &Vec<String>)> {
        self.groups.iter().filter(move |(group, _)| {
            node.allowed_dialer_group
                .as_ref()
                .is_none_or(|list| list.contains(group))
        })
    }

    fn is_locked(&self, node: &Node) -> bool {
        node.uses_adtp_transport()
            || node
                .allowed_dialer_group
                .as_ref()
                .is_some_and(Vec::is_empty)
            || (node.kind == "hy2"
                && node.option("ports").is_some()
                && self.direct_handlers.is_empty())
    }

    fn is_compatible_hop(&self, node: &Node, candidate: &str) -> bool {
        if candidate == node.name {
            return false;
        }
        let is_proxy = self.nodes.contains_key(candidate);
        let has_dialer = is_proxy || self.direct_handlers.contains_key(candidate);
        if node.kind == "hy2" && is_proxy && !self.nodes[candidate].udp_enabled() {
            return false;
        }
        if has_dialer && node.kind == "hy2" && node.option("ports").is_some() {
            return false;
        }
        if candidate != DIRECT && node.uses_external_sip003_transport() {
            return false;
        }
        true
    }

    fn candidates(&self, node: &Node) -> Vec<String> {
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
        for name in self.direct_handlers.keys() {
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

    fn is_allowed_override(&self, node: &Node, value: &str) -> bool {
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

    // Engine serializes all writers (including reload and ordinary group selection)
    // with Runtime::operation. Readers continue using the last successful graph.
    pub(crate) fn change(&self, name: &str, choice: Option<&str>) -> Result<(), ControlError> {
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
        *self.graph.write() = Arc::new(graph);
        Ok(())
    }

    pub(crate) fn select(
        &self,
        selectors: &Groups,
        group: &str,
        member: &str,
    ) -> Result<(), ControlError> {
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
            *self.graph.write() = Arc::new(graph);
        }
        Ok(())
    }

    pub(crate) fn has_group(&self, name: &str) -> bool {
        self.groups.contains_key(name)
    }

    pub(crate) fn entry_id(&self, name: &str) -> Option<u64> {
        self.graph.read().entries.get(name).map(|entry| entry.id)
    }

    #[allow(dead_code)]
    pub(crate) fn group_behavior(&self, name: &str) -> Option<SwitchBehavior> {
        self.group_behaviors.get(name).copied()
    }

    pub(crate) fn handler(self: &Arc<Self>, name: &str) -> Arc<dyn Handler> {
        Arc::new(Outbound {
            name: name.into(),
            dialers: self.clone(),
        })
    }

    pub(crate) fn on_network_changed(&self) {
        let graph = self.graph.read().clone();
        for entry in graph.entries.values() {
            entry.handler.on_network_changed();
        }
    }
}

struct Outbound {
    name: String,
    dialers: Arc<Dialers>,
}

impl Outbound {
    fn current(&self) -> Arc<Entry> {
        self.dialers.graph.read().entries[&self.name].clone()
    }
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        self.current().handler.connect(flow).await
    }
    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        self.current().handler.associate(flow).await
    }
    // One snapshot owns the relay until it ends. A node that declines has done no
    // I/O, so the caller's later connect() may use a newer graph.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<Option<tokio::net::TcpStream>> {
        let entry = self.current();
        entry
            .handler
            .relay_direct_tcp(client, flow, prefix, reply, meter)
            .await
    }
    fn on_network_changed(&self) {
        self.current().handler.on_network_changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(extra: &str, members: &str) -> Result<Arc<Dialers>> {
        let cfg = Config::parse(
            std::path::Path::new("test.yaml"),
            &format!(
                r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: a, type: socks5, server: localhost, port: 1234}}
  - {{name: b, type: socks5, server: localhost, port: 1235, {extra}}}
  - {{name: c, type: socks5, server: localhost, port: 1236, dialer-proxy: b}}
groups:
  - {{name: pick, type: select, proxies: [a]}}
  - {{name: pool, type: dialer, proxies: [{members}]}}
route: [ 'MATCH,c' ]
"#
            ),
        )?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        Dialers::new(&cfg, &groups, None, None)
    }

    #[test]
    fn dialer_store_persists_overrides_and_ignores_incompatible_on_reload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(crate::state::SelectStore::open(dir.path())?);
        let parse = |yaml: &str| {
            Config::parse(std::path::Path::new("test.yaml"), yaml).map(|cfg| {
                let groups = Groups::new(
                    cfg.outbounds.iter().map(|n| n.name.clone()),
                    selectors(&cfg).unwrap(),
                )
                .unwrap();
                (cfg, groups)
            })
        };
        let yaml_ok = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: a, type: socks5, server: localhost, port: 1234}
  - {name: b, type: socks5, server: localhost, port: 1235}
  - {name: edge, type: socks5, server: localhost, port: 1236, dialer-proxy: pool}
groups:
  - {name: pool, type: dialer, proxies: [a, b]}
route: ['MATCH,edge']
"#;
        let (cfg, groups) = parse(yaml_ok)?;
        let dialers = Dialers::new(&cfg, &groups, None, Some(store.clone()))?;
        dialers.change("edge", Some("b")).unwrap();

        let reopened = Arc::new(crate::state::SelectStore::open(dir.path())?);
        let (cfg2, groups2) = parse(yaml_ok)?;
        let dialers2 = Dialers::new(&cfg2, &groups2, None, Some(reopened.clone()))?;
        assert_eq!(dialers2.snapshot(Some("edge")).unwrap()["now"], "b");

        // Deleting override restores configured default on reload.
        dialers2.change("edge", None).unwrap();
        let (cfg3, groups3) = parse(yaml_ok)?;
        let dialers3 = Dialers::new(&cfg3, &groups3, None, Some(reopened.clone()))?;
        assert_eq!(dialers3.snapshot(Some("edge")).unwrap()["now"], "a");
        assert!(dialers3.snapshot(Some("edge")).unwrap()["override"].is_null());

        // Incompatible persisted override creating a cycle is safely ignored.
        dialers3.change("a", Some("b")).unwrap();
        let yaml_cycle = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: a, type: socks5, server: localhost, port: 1234}
  - {name: b, type: socks5, server: localhost, port: 1235, dialer-proxy: a}
groups:
  - {name: pool, type: dialer, proxies: [b, DIRECT]}
route: ['MATCH,a']
"#;
        let (cfg4, groups4) = parse(yaml_cycle)?;
        let dialers4 = Dialers::new(&cfg4, &groups4, None, Some(reopened))?;
        assert_eq!(dialers4.snapshot(Some("a")).unwrap()["now"], "DIRECT");
        Ok(())
    }

    #[test]
    fn supports_direct_reject_overrides_and_rejects_invalid_options() -> Result<()> {
        let parse = |outbounds: &str, groups: &str| -> Result<(Config, Groups)> {
            let cfg = Config::parse(
                std::path::Path::new("test.yaml"),
                &format!(
                    "inbounds:\n  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}\n{outbounds}\n{groups}\nroute: ['MATCH,DIRECT']\n"
                ),
            )?;
            let groups = Groups::new(
                cfg.outbounds.iter().map(|n| n.name.clone()),
                selectors(&cfg)?,
            )?;
            Ok((cfg, groups))
        };

        // Built-in explicit DIRECT & REJECT + proxy node without dialer-proxy.
        let (cfg, groups) = parse(
            "outbounds:\n  - {name: DIRECT, type: direct}\n  - {name: REJECT, type: reject}\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1081}",
            "groups: []",
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;
        assert!(dialers.snapshot(None).unwrap().as_object().is_some());

        // Overriding DIRECT with socks5: node with dialer_proxy=None stays independent (no cycle),
        // while node with dialer-proxy=DIRECT chains through overridden DIRECT (depth 2).
        let (cfg2, groups2) = parse(
            "outbounds:\n  - {name: DIRECT, type: socks5, server: 127.0.0.1, port: 1081}\n  - {name: free, type: socks5, server: 127.0.0.1, port: 1082}\n  - {name: via_direct, type: socks5, server: 127.0.0.1, port: 1083, dialer-proxy: DIRECT}",
            "groups: []",
        )?;
        let dialers2 = Dialers::new(&cfg2, &groups2, None, None)?;
        let g = dialers2.graph.read();
        assert_eq!(g.entries["DIRECT"].depth, 1);
        assert_eq!(g.entries["free"].depth, 1);
        assert_eq!(g.entries["via_direct"].depth, 2);

        // Overriding DIRECT with reject forbids dialer-proxy: DIRECT.
        let (cfg_rej, groups_rej) = parse(
            "outbounds:\n  - {name: DIRECT, type: reject}\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1081, dialer-proxy: DIRECT}",
            "groups: []",
        )?;
        assert!(Dialers::new(&cfg_rej, &groups_rej, None, None).is_err());

        // Extra unknown options or dialer-proxy on direct/reject must fail.
        for bad_out in [
            "outbounds:\n  - {name: DIRECT, type: direct, extra: 1}",
            "outbounds:\n  - {name: REJECT, type: reject, extra: 1}",
            "outbounds:\n  - {name: DIRECT, type: direct, dialer-proxy: a}\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1081}",
            "outbounds:\n  - {name: REJECT, type: reject, allowed-dialer-group: []}",
        ] {
            let (bad_cfg, bad_groups) = parse(bad_out, "groups: []")?;
            assert!(
                Dialers::new(&bad_cfg, &bad_groups, None, None).is_err(),
                "{bad_out}"
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_defaults_and_permissions() {
        for extra in [
            "dialer-proxy: b",
            "dialer-proxy: c",
            "dialer-proxy: missing",
            "dialer-proxy: pick",
            "dialer-proxy: null",
            "allowed-dialer-group: null",
            "allowed-dialer-group: pool",
            "allowed-dialer-group: [a]",
            "allowed-dialer-group: [pick]",
            "allowed-dialer-group: [pool, missing]",
        ] {
            assert!(load(extra, "a").is_err(), "{extra}");
        }
        for members in ["", "unknown", "pick", "REJECT", "pool", "a, c"] {
            assert!(load("dialer-proxy: pool", members).is_err(), "{members}");
        }
        // Restricting API overrides does not invalidate the configured default.
        assert!(load("dialer-proxy: a, allowed-dialer-group: []", "a").is_ok());
    }

    #[test]
    fn updates_only_transitive_dependents() -> Result<()> {
        let dialers = load("dialer-proxy: a", "a, DIRECT, c")?;
        let before = dialers.graph.read().clone();
        assert!(dialers.change("b", Some("c")).is_err());
        assert!(Arc::ptr_eq(&before, &dialers.graph.read()));
        dialers.change("b", Some(DIRECT)).unwrap();
        let after = dialers.graph.read().clone();
        assert!(Arc::ptr_eq(&before.entries["a"], &after.entries["a"]));
        for name in ["b", "c"] {
            assert!(!Arc::ptr_eq(&before.entries[name], &after.entries[name]));
        }
        assert_eq!(before.entries["c"].depth, 3);
        assert_eq!(after.entries["c"].depth, 2);
        Ok(())
    }

    #[test]
    fn unrestricted_outbounds_can_chain_without_dialer_groups() -> Result<()> {
        let cfg = Config::parse(
            std::path::Path::new("test.yaml"),
            r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: transit, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: http_only, type: http, server: 127.0.0.1, port: 1082}
  - {name: landing, type: hy2, server: example.com, port: 443, password: secret}
  - {name: pinned, type: socks5, server: 127.0.0.1, port: 1083, allowed-dialer-group: []}
groups:
  - {name: PROXY, type: select, proxies: [transit, landing]}
route: ['MATCH,PROXY']
"#,
        )?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;

        let snap = dialers.snapshot(None).unwrap();
        assert_eq!(snap["dialers"]["pinned"]["locked"], json!(true));
        assert_eq!(snap["dialers"]["pinned"]["candidates"], json!([]));
        // HY2 landing filters out non-UDP `http_only` from candidates automatically.
        assert_eq!(
            snap["dialers"]["landing"]["candidates"],
            json!(["DIRECT", "pinned", "transit"])
        );

        // Chaining landing -> transit works without any `type: dialer` group.
        dialers.change("landing", Some("transit")).unwrap();
        assert_eq!(dialers.snapshot(Some("landing")).unwrap()["now"], "transit");

        // Cycle transit -> landing is rejected with InvalidDialer.
        assert!(matches!(
            dialers.change("transit", Some("landing")),
            Err(ControlError::InvalidDialer)
        ));
        // HY2 over HTTP is rejected with InvalidDialer.
        assert!(matches!(
            dialers.change("landing", Some("http_only")),
            Err(ControlError::InvalidDialer)
        ));
        // Switching back to DIRECT or resetting works cleanly.
        dialers.change("landing", Some(DIRECT)).unwrap();
        assert_eq!(dialers.snapshot(Some("landing")).unwrap()["now"], "DIRECT");
        dialers.change("landing", None).unwrap();
        assert!(dialers.snapshot(Some("landing")).unwrap()["override"].is_null());
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn pair() -> Result<(tokio::net::TcpStream, tokio::net::TcpStream)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let near = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        Ok((near, listener.accept().await?.0))
    }

    // Exercises the wrapper that Engine::build installs for every node, not a
    // directly constructed dirtls outbound.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn wrapper_forwards_raw_relay_and_pins_one_graph_entry() -> Result<()> {
        use std::time::Duration;
        use tokio::{io::AsyncReadExt, time::timeout};

        const WAIT: Duration = Duration::from_secs(5);
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = server.local_addr()?.port();
        let cfg = Config::parse(
            std::path::Path::new("test.yaml"),
            &format!(
                r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: a, type: socks5, server: 127.0.0.1, port: 9}}
  - name: v
    type: vless
    server: 127.0.0.1
    port: {port}
    uuid: 6ba7b810-9dad-11d1-80b4-00c04fd430c8
    transport:
      type: dirtls-reality-vision
      config:
        server-name: example.com
        public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
        splice-secret: wrapper-test
groups:
  - {{name: pool, type: dialer, proxies: [a, DIRECT]}}
route: [ 'MATCH,v' ]
"#
            ),
        )?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;
        let node = dialers.handler("v");
        let flow = || Flow {
            user: None,
            inbound: "app".into(),
            source: "127.0.0.1:1".parse().unwrap(),
            host: "example.org".into(),
            port: 443,
        };
        let reply = calibox_transport::TcpReply {
            ok: b"OK",
            err: b"NO",
        };

        // No dialer-proxy: the node takes the socket, dials and answers first.
        let (mut app, client) = pair().await?;
        let held = node.clone();
        let relay = tokio::spawn(async move {
            held.relay_direct_tcp(client, flow(), &[], reply, None)
                .await
        });
        let (mut upstream, _) = timeout(WAIT, server.accept()).await??;
        let mut ok = [0u8; 2];
        timeout(WAIT, app.read_exact(&mut ok)).await??;
        assert_eq!(&ok, b"OK");

        // Later connections follow the new graph and decline without any I/O.
        dialers.change("v", Some("a")).unwrap();
        let (mut app2, client2) = pair().await?;
        let declined = node
            .relay_direct_tcp(client2, flow(), &[], reply, None)
            .await?;
        assert!(declined.is_some());
        assert!(
            timeout(Duration::from_millis(100), server.accept())
                .await
                .is_err()
        );
        drop(declined);
        assert_eq!(timeout(WAIT, app2.read(&mut ok)).await??, 0);

        // The first connection keeps the entry it started with.
        assert!(!relay.is_finished());
        assert!(
            timeout(Duration::from_millis(100), upstream.read(&mut ok))
                .await
                .is_err()
        );

        // Cancellation drops the relay and both sockets with it.
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        assert_eq!(timeout(WAIT, upstream.read(&mut ok)).await??, 0);
        assert_eq!(timeout(WAIT, app.read(&mut ok)).await??, 0);
        Ok(())
    }

    #[tokio::test]
    async fn custom_direct_outbound_as_dialer_proxy_preserves_and_applies_options() -> Result<()> {
        use tokio::net::{TcpListener, UdpSocket};

        let tcp_server = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_addr = tcp_server.local_addr()?;
        let udp_server = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_addr = udp_server.local_addr()?;

        let resolver: Arc<calibox_transport::net::HostResolver> = Arc::new(move |host, port| {
            Box::pin(async move {
                if host == "tcp.test" && port == tcp_addr.port() {
                    Ok(vec![tcp_addr])
                } else if host == "udp.test" && port == udp_addr.port() {
                    Ok(vec![udp_addr])
                } else {
                    Ok(vec![])
                }
            })
        });

        let yaml = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - name: direct-v6
    type: direct
    enable-tfo: true
    happy-eyeballs:
      enable: true
      try-delay-ms: 50
      enable-prioritize-ipv6: true
      interleave: 2
      max-concurrent-try: 3
  - name: direct-plain
    type: direct
    enable-tfo: false
    happy-eyeballs:
      enable: false
  - {name: a, type: socks5, server: 127.0.0.1, port: 1234, dialer-proxy: direct-v6}
groups:
  - {name: pool, type: dialer, proxies: [direct-v6, direct-plain, DIRECT]}
route: ['MATCH,a']
"#;
        let cfg = Config::parse(std::path::Path::new("test.yaml"), yaml)?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, Some(resolver), None)?;

        let direct_v6 = &dialers.direct_handlers["direct-v6"];
        assert!(direct_v6.options.tfo);
        assert_eq!(
            direct_v6.happy_eyeballs,
            Some(calibox_transport::net::HappyEyeballs {
                try_delay: std::time::Duration::from_millis(50),
                prioritize_ipv6: Some(true),
                interleave: 2,
                max_concurrent_try: 3,
            })
        );
        let direct_plain = &dialers.direct_handlers["direct-plain"];
        assert!(!direct_plain.options.tfo);
        assert!(direct_plain.happy_eyeballs.is_none());

        assert_eq!(dialers.snapshot(Some("a")).unwrap()["now"], "direct-v6");
        let before = dialers.graph.read().entries["a"].clone();
        assert_eq!(before.via.as_deref(), Some("direct-v6"));

        // Switching between custom direct outbounds and built-in DIRECT rebuilds the entry.
        dialers.change("a", Some("direct-plain")).unwrap();
        let mid = dialers.graph.read().entries["a"].clone();
        assert!(!Arc::ptr_eq(&before, &mid));
        assert_eq!(mid.via.as_deref(), Some("direct-plain"));

        dialers.change("a", Some(DIRECT)).unwrap();
        let after = dialers.graph.read().entries["a"].clone();
        assert!(!Arc::ptr_eq(&mid, &after));
        assert_eq!(after.via, None);

        // Verify DirectDialer TCP & UDP paths use the configured resolver and options.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let accept = tokio::spawn(async move {
            let (mut peer, _) = tcp_server.accept().await?;
            let mut buf = [0u8; 2];
            peer.read_exact(&mut buf).await?;
            std::io::Result::Ok(buf)
        });
        let mut stream = direct_v6
            .connect(Flow {
                user: None,
                inbound: "dialer/0".into(),
                source: "127.0.0.1:0".parse().unwrap(),
                host: "tcp.test".into(),
                port: tcp_addr.port(),
            })
            .await?;
        stream.write_all(b"hi").await?;
        assert_eq!(&accept.await??, b"hi");

        let mut assoc = direct_v6
            .associate(Flow {
                user: None,
                inbound: "dialer/1".into(),
                source: "127.0.0.1:0".parse().unwrap(),
                host: "udp.test".into(),
                port: udp_addr.port(),
            })
            .await?
            .expect("direct dialer must support UDP");
        assoc.send(b"ping".to_vec()).await?;
        let mut buf = [0u8; 16];
        let (n, _) = udp_server.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"ping");
        Ok(())
    }

    #[test]
    fn persisted_incompatible_dialer_group_selection_falls_back_on_reload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(crate::state::SelectStore::open(dir.path())?);
        let parse = |yaml: &str| -> Result<(Config, Groups)> {
            let cfg = Config::parse(std::path::Path::new("test.yaml"), yaml)?;
            let groups = Groups::new(
                cfg.outbounds.iter().map(|n| n.name.clone()),
                selectors(&cfg)?,
            )?;
            Ok((cfg, groups))
        };

        // Initial config: non-hidden dialer group switched to HTTP node (no UDP) and persisted.
        let yaml_initial = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: udp_ok, type: socks5, server: 127.0.0.1, port: 1234}
  - {name: no_udp, type: http, server: 127.0.0.1, port: 1235}
  - {name: edge, type: socks5, server: 127.0.0.1, port: 1236, dialer-proxy: relay}
groups:
  - {name: relay, type: dialer, enable-hidden: false, proxies: [udp_ok, no_udp]}
route: ['MATCH,edge']
"#;
        let (cfg1, groups1) = parse(yaml_initial)?;
        let dialers1 = Dialers::new(&cfg1, &groups1, None, Some(store.clone()))?;
        dialers1.select(&groups1, "relay", "no_udp").unwrap();
        assert_eq!(groups1.resolve("relay")?, "no_udp");

        // Reload config where HY2 binds to the non-hidden dialer group: stale persisted `no_udp`
        // falls back to `udp_ok` instead of blocking startup/reload, and Groups stays in sync.
        let yaml_hy2 = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: udp_ok, type: socks5, server: 127.0.0.1, port: 1234}
  - {name: no_udp, type: http, server: 127.0.0.1, port: 1235}
  - {name: edge, type: hy2, server: example.com, port: 443, password: secret, dialer-proxy: relay}
groups:
  - {name: relay, type: dialer, enable-hidden: false, proxies: [udp_ok, no_udp]}
route: ['MATCH,edge']
"#;
        let reopened = Arc::new(crate::state::SelectStore::open(dir.path())?);
        let (cfg2, mut groups2) = parse(yaml_hy2)?;
        groups2.restore(reopened.load_group_selections()?);
        assert_eq!(groups2.resolve("relay")?, "no_udp");

        let dialers2 = Dialers::new(&cfg2, &groups2, None, Some(reopened.clone()))?;
        assert_eq!(dialers2.snapshot(Some("edge")).unwrap()["now"], "udp_ok");
        assert_eq!(groups2.resolve("relay")?, "udp_ok");

        // If NO member in the group supports UDP, startup/reload must still fail.
        let yaml_no_compatible = r#"
inbounds:
  - {name: app, type: socks5, listen: '127.0.0.1:1080'}
outbounds:
  - {name: no_udp, type: http, server: 127.0.0.1, port: 1235}
  - {name: no_udp2, type: http, server: 127.0.0.1, port: 1236}
  - {name: edge, type: hy2, server: example.com, port: 443, password: secret, dialer-proxy: relay}
groups:
  - {name: relay, type: dialer, enable-hidden: false, proxies: [no_udp, no_udp2]}
route: ['MATCH,edge']
"#;
        let (cfg3, mut groups3) = parse(yaml_no_compatible)?;
        groups3.restore(reopened.load_group_selections()?);
        assert!(Dialers::new(&cfg3, &groups3, None, Some(reopened)).is_err());
        Ok(())
    }

    #[test]
    fn adtp_forbids_own_dialer_proxy_but_allows_downstream_chaining() -> Result<()> {
        let psk = "ab".repeat(32);
        let parse = |yaml: &str| -> Result<(Config, Groups)> {
            let cfg = Config::parse(std::path::Path::new("test.yaml"), yaml)?;
            let groups = Groups::new(
                cfg.outbounds.iter().map(|n| n.name.clone()),
                selectors(&cfg)?,
            )?;
            Ok((cfg, groups))
        };

        // 1. ADTP node with its own dialer-proxy is rejected with a clear error
        let bad_yaml = format!(
            r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: hop, type: socks5, server: 127.0.0.1, port: 1234}}
  - name: adtp_node
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    dialer-proxy: hop
    transport:
      type: adtp-udp
      config:
        psk: "{psk}"
route: ['MATCH,adtp_node']
"#
        );
        let (cfg_bad, groups_bad) = parse(&bad_yaml)?;
        let err = Dialers::new(&cfg_bad, &groups_bad, None, None)
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("cannot configure dialer-proxy"),
            "{err:#}"
        );

        // 2. Downstream node pointing dialer-proxy to an ADTP node succeeds
        let ok_yaml = format!(
            r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - name: adtp_node
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    transport:
      type: adtp-udp
      config:
        psk: "{psk}"
  - {{name: downstream, type: socks5, server: 127.0.0.1, port: 1235, dialer-proxy: adtp_node}}
route: ['MATCH,downstream']
"#
        );
        let (cfg_ok, groups_ok) = parse(&ok_yaml)?;
        let dialers = Dialers::new(&cfg_ok, &groups_ok, None, None)?;
        assert_eq!(
            dialers.snapshot(Some("downstream")).unwrap()["now"],
            "adtp_node"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn proxy_and_direct_dialer_bind_source_ip_and_live_switch() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp_server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_server.local_addr()?.port();
        let (peer_tx, mut peer_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, peer)) = tcp_server.accept().await {
                let _ = peer_tx.send(peer.ip());
                tokio::spawn(async move {
                    let mut buf = [0u8; 3];
                    if sock.read_exact(&mut buf).await.is_ok() {
                        // Minimal SOCKS5 greeting + CONNECT reply so proxy Outbound succeeds
                        let _ = sock.write_all(&[5, 0]).await;
                        let mut req = [0u8; 10];
                        if sock.read_exact(&mut req).await.is_ok() {
                            let _ = sock.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                        }
                    }
                });
            }
        });

        let yaml = format!(
            r#"
inbounds:
  - {{name: app, type: socks5, listen: '127.0.0.1:1080'}}
outbounds:
  - {{name: wan1, type: direct, bind-address: '127.0.0.2'}}
  - {{name: wan2, type: direct, bind-address: '127.0.0.3'}}
  - name: direct_bound
    type: socks5
    server: 127.0.0.1
    port: {tcp_port}
    bind-address: '127.0.0.4'
  - name: dynamic_edge
    type: socks5
    server: 127.0.0.1
    port: {tcp_port}
    dialer-proxy: wan_pool
    allowed-dialer-group: [wan_pool]
groups:
  - {{name: wan_pool, type: dialer, proxies: [wan1, wan2]}}
route: ['MATCH,DIRECT']
"#
        );
        let cfg = Config::parse(std::path::Path::new("test.yaml"), &yaml)?;
        let groups = Groups::new(
            cfg.outbounds.iter().map(|n| n.name.clone()),
            selectors(&cfg)?,
        )?;
        let dialers = Dialers::new(&cfg, &groups, None, None)?;

        let mk_flow = || Flow {
            user: None,
            inbound: "app".into(),
            source: "127.0.0.1:12345".parse().unwrap(),
            host: "127.0.0.1".into(),
            port: 80,
        };

        // 1. Proxy outbound with its own bind-address: 127.0.0.4
        let _s = dialers.handler("direct_bound").connect(mk_flow()).await?;
        assert_eq!(
            peer_rx.recv().await,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 4)))
        );

        // 2. Proxy outbound chained over dialer group wan_pool (defaults to wan1 = 127.0.0.2)
        let _s = dialers.handler("dynamic_edge").connect(mk_flow()).await?;
        assert_eq!(
            peer_rx.recv().await,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)))
        );

        // 3. Live switch dynamic_edge to wan2 = 127.0.0.3
        dialers.change("dynamic_edge", Some("wan2")).unwrap();
        let _s = dialers.handler("dynamic_edge").connect(mk_flow()).await?;
        assert_eq!(
            peer_rx.recv().await,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 3)))
        );

        Ok(())
    }
}
