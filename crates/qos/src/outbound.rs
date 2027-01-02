//! `rate-limit` of an outbound.

use crate::{
    Rate,
    flow::FlowQos,
    shaper::{Gate, Shaper},
    spec::Limit,
};
use anyhow::{Result, ensure};
use async_trait::async_trait;
use calibox_transport::{
    Flow, Handler, Stream,
    icmp::{IcmpEchoReply, IcmpEchoRequest},
    udp::Association,
};
use serde::{Deserialize, Deserializer, de::Error};
use std::{collections::HashMap, sync::Arc};

/// Seconds of traffic that may pass at once after a pause.
const BURST: f64 = 0.1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimit {
    pub enable: bool,
    #[serde(deserialize_with = "rate")]
    pub tx: Option<Rate>,
    #[serde(deserialize_with = "rate")]
    pub rx: Option<Rate>,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            enable: true,
            tx: None,
            rx: None,
        }
    }
}

impl RateLimit {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.enable || self.tx.is_some() || self.rx.is_some(),
            "rate-limit needs tx or rx"
        );
        Ok(())
    }
}

fn rate<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Rate>, D::Error> {
    let raw = String::deserialize(deserializer)?;
    Rate::parse(&raw)
        .map(Some)
        .map_err(|error| D::Error::custom(format!("invalid rate-limit {raw:?}: {error:#}")))
}

/// The buckets of one node, shared by all its connections. A node without a limit has none.
pub struct OutboundLimit {
    config: RateLimit,
    pub(crate) flow: FlowQos,
}

/// By the name of the node.
pub type OutboundLimits = HashMap<String, Arc<OutboundLimit>>;

impl OutboundLimit {
    /// `None` if there is nothing to limit, so that the node stays as it is.
    pub fn new(config: RateLimit) -> Option<Self> {
        if !config.enable || (config.tx.is_none() && config.rx.is_none()) {
            return None;
        }
        let shaper = |rate: Option<Rate>| {
            Arc::new(Shaper::limited(
                rate.map(|rate| Limit { rate, burst: BURST }),
            ))
        };
        Some(Self {
            config,
            flow: FlowQos::new(shaper(config.tx), shaper(config.rx), 0),
        })
    }

    pub fn config(&self) -> &RateLimit {
        &self.config
    }

    pub fn outbound(self: &Arc<Self>, inner: Arc<dyn Handler>) -> Arc<dyn Handler> {
        Arc::new(LimitedOutbound {
            inner,
            limit: self.clone(),
        })
    }

    pub fn datagram(&self, inner: Association) -> Association {
        self.flow.datagram(inner)
    }

    /// Runs `ping` when there is room for the request and returns when there is room for the reply.
    pub async fn ping(
        &self,
        len: usize,
        ping: impl Future<Output = Result<IcmpEchoReply>>,
    ) -> Result<IcmpEchoReply> {
        let (up, down) = self.flow.gates();
        pass(up, len).await;
        let reply = ping.await?;
        pass(down, reply.payload.len()).await;
        Ok(reply)
    }
}

async fn pass(mut gate: Gate, len: usize) {
    gate.charge(len);
    gate.open().await;
}

/// Everything that would let the kernel or a tunnel move the data past the limit keeps the default
/// of [`Handler`], which declines.
struct LimitedOutbound {
    inner: Arc<dyn Handler>,
    limit: Arc<OutboundLimit>,
}

#[async_trait]
impl Handler for LimitedOutbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        Ok(self.limit.flow.stream(self.inner.connect(flow).await?))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let session = self.inner.associate(flow).await?;
        Ok(session.map(|session| self.limit.datagram(session)))
    }

    async fn ping_icmp(&self, flow: Flow, echo: IcmpEchoRequest) -> Result<IcmpEchoReply> {
        let len = echo.payload.len();
        self.limit.ping(len, self.inner.ping_icmp(flow, echo)).await
    }

    async fn query_dns(&self, query: Vec<u8>, any: bool, wait: bool) -> Result<Option<Vec<u8>>> {
        self.inner.query_dns(query, any, wait).await
    }

    fn on_network_changed(&self) {
        self.inner.on_network_changed();
    }
}
