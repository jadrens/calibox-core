//! A switch publishes one immutable handler graph. No forwarding lock spans an await.
use anyhow::{Context, Result, ensure};
use calibox_config::{Config, Node};
use calibox_group::{Group, Groups};
use calibox_transport::{Flow, Handler, Stream, udp::Association};
use calibox_webapi::ControlError;
use parking_lot::RwLock;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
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

struct Entry {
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
    direct_names: HashSet<String>,
    nodes: BTreeMap<String, Node>,
    groups: BTreeMap<String, Vec<String>>,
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
        let mut nodes = BTreeMap::new();
        for node in &cfg.outbounds {
            match node.kind.as_str() {
                "direct" => {
                    ensure!(
                        node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                        "direct outbound {} cannot configure dialer-proxy or allowed-dialer-group",
                        node.name
                    );
                    let _: calibox_outbound::DirectOptions = node.decode()?;
                    direct_names.insert(node.name.clone());
                }
                "reject" => {
                    ensure!(
                        node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                        "reject outbound {} cannot configure dialer-proxy or allowed-dialer-group",
                        node.name
                    );
                    let _: calibox_outbound::RejectOptions = node.decode()?;
                    direct_names.remove(&node.name);
                }
                _ => {
                    direct_names.remove(&node.name);
                    nodes.insert(node.name.clone(), node.clone());
                }
            }
        }
        let is_node = |name: &str| direct_names.contains(name) || nodes.contains_key(name);
        let mut groups = BTreeMap::new();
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
                selectors.resolve(&group.name)?
            };
            choices.members.insert(group.name.clone(), member);
            groups.insert(group.name.clone(), group.proxies.clone());
        }
        for node in nodes.values() {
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
        let mut this = Self {
            resolver,
            store,
            direct_names,
            nodes,
            groups,
            graph: RwLock::default(),
        };
        this.check_defaults()?;
        let mut graph = None;
        if let Some(store) = &this.store {
            let saved = store.load_dialer_overrides()?;
            if !saved.is_empty() {
                let mut with_overrides = choices.clone();
                for (name, choice) in saved {
                    if let Some(node) = this.nodes.get(&name)
                        && this.is_allowed_override(node, &choice)
                    {
                        with_overrides.overrides.insert(name, choice);
                    }
                }
                if !with_overrides.overrides.is_empty() {
                    match this.build(with_overrides) {
                        Ok(built) => graph = Some(built),
                        Err(err) => {
                            tracing::warn!(%err, "ignoring incompatible persisted dialer overrides");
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
                let parent = via.and_then(|v| entries.get(v));
                let depth = parent.map_or(1, |p| p.depth + 1);
                ensure!(depth <= MAX_DEPTH, "dialer chain exceeds {MAX_DEPTH} nodes");
                if let Some(previous) = old.entries.get(current)
                    && previous.via.as_deref() == via
                    && parent.is_none_or(|p| {
                        via.and_then(|v| old.entries.get(v))
                            .is_some_and(|old| Arc::ptr_eq(p, old))
                    })
                {
                    entries.insert(current.into(), previous.clone());
                    continue;
                }
                if node.kind == "hy2"
                    && let Some(via_name) = via
                {
                    ensure!(
                        self.nodes[via_name].udp_enabled(),
                        "HY2 requires UDP from dialer {via_name}"
                    );
                }
                let handler = calibox_outbound::build_with_resolver(
                    node,
                    parent.map(|p| calibox_transport::Dialer::new(p.handler.clone())),
                    self.resolver.clone(),
                )
                .with_context(|| format!("building outbound {current}"))?;
                entries.insert(
                    current.into(),
                    Arc::new(Entry {
                        handler,
                        via: via.map(Into::into),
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

    fn is_allowed_override(&self, node: &Node, value: &str) -> bool {
        self.allowed(node)
            .any(|(group, list)| group == value || list.iter().any(|member| member == value))
    }

    pub(crate) fn snapshot(&self, name: Option<&str>) -> Result<Value, ControlError> {
        let graph = self.graph.read().clone();
        let choices = &graph.choices;
        let describe = |node: &Node| {
            let groups: Vec<_> = self
                .allowed(node)
                .map(|(name, all)| json!({"name":name,"all":all,"now":choices.members[name]}))
                .collect();
            json!({"name":node.name, "default":node.dialer_proxy.as_deref().unwrap_or(DIRECT),
                "override":choices.overrides.get(&node.name), "selected":choices.selected(node).unwrap_or(DIRECT),
                "now":choices.via(node).unwrap_or(DIRECT), "groups":groups})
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

    pub(crate) fn handler(self: &Arc<Self>, name: &str) -> Arc<dyn Handler> {
        Arc::new(Outbound {
            name: name.into(),
            dialers: self.clone(),
        })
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
    #[cfg(target_os = "linux")]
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

    #[cfg(target_os = "linux")]
    async fn pair() -> Result<(tokio::net::TcpStream, tokio::net::TcpStream)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let near = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        Ok((near, listener.accept().await?.0))
    }

    // Exercises the wrapper that Engine::build installs for every node, not a
    // directly constructed dirtls outbound.
    #[cfg(target_os = "linux")]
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
    server-name: example.com
    public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
    splice-secret: wrapper-test
    security: {{type: dirtls-reality-vision}}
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
}
