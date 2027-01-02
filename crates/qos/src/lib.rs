//! Weighted bandwidth sharing and rate limits for routed flows.
//!
//! The layer only exists for connections that need it: the engine holds no [`Qos`] at all
//! when it is disabled, and [`Qos::attach`] returns `None` for flows nothing would shape.
//! [`OutboundLimit`] is the limit of one node, for all flows through it.

mod auto;
mod config;
mod flow;
mod outbound;
mod shaper;
mod spec;
#[cfg(test)]
mod tests;

pub use config::{Bandwidth, QosConfig};
pub use flow::FlowQos;
pub use outbound::{OutboundLimit, OutboundLimits, RateLimit};
pub use spec::{Limit, Rate, RuleQos, RuleTag, split_limit};

use parking_lot::Mutex;
use shaper::Shaper;
use std::{collections::HashMap, sync::Arc};

/// Class of the flows whose rule carries no QoS.
const DEFAULT_CLASS: usize = 0;

/// One shaper per direction plus the classes known to both.
pub struct Qos {
    config: QosConfig,
    up: Arc<Shaper>,
    down: Arc<Shaper>,
    /// Class index by rule. Both shapers add classes in lockstep, so one index serves both.
    /// Entries stay for the lifetime of `Qos`: dropping an idle one would refill its bucket.
    classes: Mutex<HashMap<Box<str>, usize>>,
}

impl Qos {
    pub fn new(config: QosConfig) -> Self {
        let shaper = |bandwidth| Arc::new(Shaper::new(bandwidth, config.default_weight));
        Self {
            up: shaper(config.up),
            down: shaper(config.down),
            classes: Mutex::default(),
            config,
        }
    }

    pub fn config(&self) -> &QosConfig {
        &self.config
    }

    /// Weights only mean something when every flow takes part, so the bandwidth is shared
    /// out only while at least one rule in the active table sets a weight.
    pub fn set_sharing(&self, enabled: bool) {
        self.up.set_sharing(enabled);
        self.down.set_sharing(enabled);
    }

    /// The shaping handle for a new flow, or `None` when the flow should stay untouched.
    pub fn attach(&self, rule: Option<&RuleTag>) -> Option<FlowQos> {
        let class = match rule {
            Some(tag) => self.class(tag),
            None if self.up.sharing() => DEFAULT_CLASS,
            None => return None,
        };
        Some(FlowQos::new(self.up.clone(), self.down.clone(), class))
    }

    fn class(&self, tag: &RuleTag) -> usize {
        let mut classes = self.classes.lock();
        if let Some(index) = classes.get(&tag.key) {
            return *index;
        }
        let weight = tag.qos.weight.unwrap_or(self.config.default_weight);
        let index = self.up.add_class(weight, tag.qos.up);
        let same = self.down.add_class(weight, tag.qos.down);
        debug_assert_eq!(index, same);
        classes.insert(tag.key.clone(), index);
        index
    }
}
