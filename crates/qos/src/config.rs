use crate::Rate;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

/// Full bandwidth of one direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Bandwidth {
    /// Estimate it from the traffic.
    #[default]
    Auto,
    Fixed(Rate),
}

impl<'de> Deserialize<'de> for Bandwidth {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if raw.trim().eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        Rate::parse(&raw)
            .map(Self::Fixed)
            .map_err(|error| D::Error::custom(format!("invalid QoS bandwidth {raw:?}: {error:#}")))
    }
}

/// `"auto"` or bytes per second.
impl Serialize for Bandwidth {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::Fixed(rate) => serializer.serialize_u64(rate.bytes_per_sec()),
        }
    }
}

fn weight<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let raw = u32::deserialize(deserializer)?;
    crate::spec::parse_weight(&raw.to_string()).map_err(|e| D::Error::custom(format!("{e:#}")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct QosConfig {
    pub enable: bool,
    pub up: Bandwidth,
    pub down: Bandwidth,
    /// Weight of flows whose rule sets none.
    #[serde(deserialize_with = "weight")]
    pub default_weight: u32,
}

impl Default for QosConfig {
    fn default() -> Self {
        Self {
            enable: false,
            up: Bandwidth::Auto,
            down: Bandwidth::Auto,
            default_weight: 100,
        }
    }
}
