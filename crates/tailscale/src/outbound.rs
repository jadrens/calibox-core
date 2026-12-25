use crate::{
    config::Config,
    net::Net,
    node::Handle,
    view::{Lookup, View},
};
use anyhow::{Context, Result, bail, ensure};
use calibox_dns::QueryNode;
use calibox_transport::{
    Dialer, Flow, Handler, Stream,
    net::{BindOptions, HostResolver},
    udp::{Association, Connected},
};
use calibox_wireguard::{Names, Target};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{RData, Record, RecordType},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;

/// Enough to log in, get the map and find a relay.
const START_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_TARGETS: usize = 4;
/// In seconds. The addresses of nodes hardly ever change.
const DNS_TTL: u32 = 60;

pub struct Outbound {
    config: Arc<Config>,
    net: Net,
    tcp_buffer: usize,
    node: parking_lot::Mutex<Option<Arc<Handle>>>,
    /// One for each list of DNS servers.
    names: parking_lot::Mutex<HashMap<Vec<String>, Arc<Names>>>,
}

impl Outbound {
    pub fn new(config: Config, tcp_buffer: usize) -> Result<Self> {
        config.check()?;
        Ok(Self {
            net: Net::new(&config)?,
            config: Arc::new(config),
            tcp_buffer,
            node: Default::default(),
            names: Default::default(),
        })
    }

    pub fn with_resolver(mut self, resolver: Option<Arc<HostResolver>>) -> Self {
        self.net.resolver = resolver;
        self
    }

    pub fn with_bind(mut self, bind: BindOptions) -> Self {
        self.net.bind = bind;
        self
    }

    pub fn with_dialer(mut self, dialer: Option<Dialer>) -> Self {
        self.net.dialer = dialer;
        self
    }

    /// The device logs in when it is used for the first time.
    fn handle(&self) -> Result<Arc<Handle>> {
        let mut node = self.node.lock();
        Ok(match &*node {
            Some(node) if node.is_running() => node.clone(),
            _ => {
                let new = Handle::open(&self.config, self.net.clone(), self.tcp_buffer)?;
                node.insert(Arc::new(new)).clone()
            }
        })
    }

    async fn view(&self) -> Result<Arc<View>> {
        timeout(START_TIMEOUT, self.handle()?.view())
            .await
            .context("Tailscale is not connected yet")?
    }

    async fn resolve(&self, view: &Arc<View>, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        let lookup = view.lookup(host, &self.config.dns);
        tracing::trace!(host, ?lookup, "Tailscale DNS");
        match lookup {
            Lookup::Known(ips) => Ok(ips),
            Lookup::Missing => bail!("{host} is not in the tailnet"),
            Lookup::Outside => {
                let addresses = self.net.resolve(host, 0).await?;
                Ok(addresses.iter().map(SocketAddr::ip).collect())
            }
            Lookup::Servers(servers) | Lookup::Public(servers) => {
                let (names, node) = self.servers(view, servers)?;
                let ipv6 = view.ips.iter().any(IpAddr::is_ipv6);
                names.lookup(host, &node, ipv6).await
            }
        }
    }

    /// The DNS servers, and how to reach them.
    fn servers(&self, view: &Arc<View>, servers: Vec<String>) -> Result<(Arc<Names>, QueryNode)> {
        let names = self.names.lock().get(&servers).cloned();
        let names = match names {
            Some(names) => names,
            None => {
                let names = Arc::new(Names::new(&servers)?);
                self.names.lock().insert(servers, names.clone());
                names
            }
        };
        let node = QueryNode {
            // Connections are kept by name, and belong to one stack.
            name: format!("tailscale-{:p}", Arc::as_ptr(&view.stack)).into(),
            handler: Arc::new(Link {
                view: view.clone(),
                net: self.net.clone(),
            }),
            remote_dns: true,
        };
        Ok((names, node))
    }

    /// The tailnet for a DNS query. Only waits for the login if the name needs it, because every
    /// name is asked here first.
    async fn dns_view(&self, host: &str, wait: bool) -> Result<Option<Arc<View>>> {
        let last = self.handle()?.last_view();
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if last.is_some() || !wait && !host.ends_with(".ts.net") {
            return Ok(last);
        }
        self.view().await.map(Some)
    }

    async fn targets(&self, view: &Arc<View>, flow: &Flow) -> Result<Vec<Target>> {
        let ips = self.resolve(view, &flow.target.host.text()).await?;
        let targets = targets(view, &ips, flow.target.port);
        ensure!(
            !targets.is_empty(),
            "no node of the tailnet leads to {}; other addresses need an exit-node",
            flow.target.host
        );
        Ok(targets)
    }
}

/// Answers with the addresses of the requested type.
fn answer(request: &Message, question: &Query, ips: &[IpAddr]) -> Message {
    let mut answer = Message::new();
    answer
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_authoritative(true)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true)
        .add_query(question.clone());
    for ip in ips {
        let data = match (question.query_type(), ip) {
            (RecordType::A, IpAddr::V4(ip)) => RData::A((*ip).into()),
            (RecordType::AAAA, IpAddr::V6(ip)) => RData::AAAA((*ip).into()),
            _ => continue,
        };
        answer.add_answer(Record::from_rdata(question.name().clone(), DNS_TTL, data));
    }
    answer
}

/// The addresses that the tailnet can reach.
fn targets(view: &View, ips: &[IpAddr], port: u16) -> Vec<Target> {
    (ips.iter().map(IpAddr::to_canonical))
        .filter(|ip| view.routes.find(*ip).is_some())
        .filter_map(|ip| Some((view.source(ip)?, SocketAddr::new(ip, port))))
        .take(MAX_TARGETS)
        .collect()
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let view = self.view().await?;
        let targets = self.targets(&view, &flow).await?;
        calibox_wireguard::connect(&view.stack, targets).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if !self.config.udp {
            return Ok(None);
        }
        let view = self.view().await?;
        let (source, target) = self.targets(&view, &flow).await?[0];
        Ok(Some(Box::new(view.stack.bind_udp(source, target)?)))
    }

    async fn query_dns(&self, query: Vec<u8>, any: bool, wait: bool) -> Result<Option<Vec<u8>>> {
        let query = Message::from_vec(&query)?;
        let question = query
            .queries()
            .first()
            .context("the DNS message has no question")?;
        let host = question.name().to_ascii();
        let Some(view) = self.dns_view(&host, wait).await? else {
            return Ok(None);
        };
        let answer = match view.lookup(&host, &self.config.dns) {
            Lookup::Known(ips) => answer(&query, question, &ips),
            Lookup::Missing => {
                let mut answer = answer(&query, question, &[]);
                answer.set_response_code(ResponseCode::NXDomain);
                answer
            }
            Lookup::Public(_) | Lookup::Outside if !any => return Ok(None),
            Lookup::Servers(servers) | Lookup::Public(servers) => {
                let (names, node) = self.servers(&view, servers)?;
                names.exchange(&query, &node).await?
            }
            Lookup::Outside => bail!("the tailnet has no DNS server for {host}"),
        };
        Ok(Some(answer.to_vec()?))
    }

    fn on_network_changed(&self) {
        if let Some(node) = &*self.node.lock() {
            node.network_changed();
        }
        for names in self.names.lock().values() {
            names.tunnel_changed();
        }
    }
}

/// Reaches DNS servers, through the tailnet if they are in it.
struct Link {
    view: Arc<View>,
    net: Net,
}

impl Link {
    async fn addresses(&self, flow: &Flow) -> Result<(Vec<IpAddr>, Vec<Target>)> {
        let addresses = self
            .net
            .resolve(&flow.target.host.text(), flow.target.port)
            .await?;
        let ips: Vec<_> = addresses.iter().map(SocketAddr::ip).collect();
        let inside = targets(&self.view, &ips, flow.target.port);
        Ok((ips, inside))
    }
}

#[async_trait::async_trait]
impl Handler for Link {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let (_, inside) = self.addresses(&flow).await?;
        if inside.is_empty() {
            return self
                .net
                .tcp(&flow.target.host.text(), flow.target.port)
                .await;
        }
        calibox_wireguard::connect(&self.view.stack, inside).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let (ips, inside) = self.addresses(&flow).await?;
        if let Some((source, target)) = inside.first() {
            let socket = self.view.stack.bind_udp(*source, *target)?;
            return Ok(Some(Box::new(socket)));
        }
        if let Some(dialer) = &self.net.dialer {
            return dialer
                .udp(&flow.target.host.text(), flow.target.port)
                .await
                .map(Some);
        }
        let ip = *ips.first().context("the DNS server has no address")?;
        let socket = calibox_transport::net::udp_socket_with_bind(ip.is_ipv4(), &self.net.bind)?;
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        socket.connect((ip, flow.target.port)).await?;
        Ok(Some(Box::new(Connected(socket))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_only_the_requested_type() {
        let ips = ["100.64.0.1".parse().unwrap(), "fd7a::1".parse().unwrap()];
        for (kind, expected) in [
            (RecordType::A, Some(ips[0])),
            (RecordType::AAAA, Some(ips[1])),
            (RecordType::TXT, None),
        ] {
            let question = Query::query("home.x.ts.net.".parse().unwrap(), kind);
            let mut request = Message::new();
            request.set_id(7).add_query(question.clone());
            let answer = answer(&request, &question, &ips);
            assert_eq!(
                (answer.id(), answer.response_code()),
                (7, ResponseCode::NoError)
            );
            let found: Vec<_> = (answer.answers().iter())
                .filter_map(|record| record.data()?.ip_addr())
                .collect();
            assert_eq!(found, expected.into_iter().collect::<Vec<_>>());
        }
    }
}
