//! `dns-route`: which outbound carries the queries for a domain.
use super::{AtomicRouting, Mode};
use anyhow::{Context as _, Result};
use calibox_dns::{QueryNode, QueryOrigin, QueryRoute};
use calibox_group::Groups;
use calibox_route::{RoutePerf, Router};
use calibox_transport::{Handler, net::BindOptions};
use parking_lot::RwLock;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::Arc,
};

pub(super) struct DnsRoute {
    /// The rules of `dns-route`. Empty for `follow-route`.
    pub(super) rules: Vec<String>,
    pub(super) own: RwLock<Router>,
    pub(super) router: Arc<RwLock<Arc<Router>>>,
    pub(super) groups: Arc<Groups>,
    pub(super) nodes: Arc<HashMap<String, Arc<dyn Handler>>>,
    pub(super) direct_binds: Arc<HashMap<String, BindOptions>>,
    pub(super) reject_nodes: Arc<HashSet<String>>,
    pub(super) routing: Arc<AtomicRouting>,
}

impl DnsRoute {
    pub(super) fn compile(
        rules: &[String],
        data_dir: &Path,
        perf: RoutePerf,
        groups: &Groups,
    ) -> Result<Router> {
        let router = calibox_route::dns_router(rules, data_dir, perf).context("dns.dns-route")?;
        for target in router.targets() {
            groups.resolve(&target).context("dns.dns-route")?;
        }
        Ok(router)
    }

    pub(super) fn route(&self, domain: &str, origin: QueryOrigin) -> Result<QueryRoute> {
        // It names this machine, whatever the rules say.
        let name = domain.trim_end_matches('.').to_ascii_lowercase();
        if name == "localhost" || name.ends_with(".localhost") {
            return Ok(QueryRoute::Direct);
        }
        let client = origin == QueryOrigin::Client;
        let target = match self.routing.load().mode {
            Mode::Direct => return Ok(QueryRoute::Direct),
            Mode::Global if client => "GLOBAL".to_owned(),
            Mode::Global => return Ok(QueryRoute::Direct),
            Mode::Rule => {
                let own = self.own.read().domain_target(domain).map(str::to_owned);
                match own {
                    Some(target) => target,
                    // The connection is known to leave through DIRECT.
                    None if !client => return Ok(QueryRoute::Direct),
                    None => match self.router.read().domain_target(domain) {
                        Some(target) => target.to_owned(),
                        None => return Ok(QueryRoute::Direct),
                    },
                }
            }
        };
        let node = self.groups.resolve(&target)?;
        if self.reject_nodes.contains(&node) {
            return Ok(QueryRoute::Reject);
        }
        let bind = self.direct_binds.get(&node);
        if bind.is_some_and(|bind| *bind == BindOptions::default()) {
            return Ok(QueryRoute::Direct);
        }
        let handler = self.nodes.get(&node).context("unavailable node")?.clone();
        Ok(QueryRoute::Node(QueryNode {
            name: node.into(),
            handler,
            remote_dns: bind.is_none(),
        }))
    }
}
