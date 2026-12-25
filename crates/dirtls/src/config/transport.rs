use serde::{Deserialize, Deserializer, de::DeserializeOwned, de::Error};
use serde_json::Value;

/// The `transport` of VLESS. `R` is for REALITY, and `L` has the types that every protocol can use.
pub(super) enum Transport<R, L> {
    DirtlsRealityVision { config: Box<R> },
    RealityVision { config: Box<R> },
    Link(L),
}

impl<R, L: Default> Default for Transport<R, L> {
    fn default() -> Self {
        Self::Link(L::default())
    }
}

impl<'de, R, L> Deserialize<'de> for Transport<R, L>
where
    R: DeserializeOwned + Default,
    L: DeserializeOwned,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
        #[serde(bound = "R: DeserializeOwned + Default")]
        enum Reality<R> {
            DirtlsRealityVision {
                #[serde(default)]
                config: Box<R>,
            },
            RealityVision {
                #[serde(default)]
                config: Box<R>,
            },
        }

        let value = Value::deserialize(deserializer)?;
        let kind = value.get("type").and_then(Value::as_str);
        if !kind.is_some_and(|kind| kind.ends_with("reality-vision")) {
            let link = serde_json::from_value(value).map_err(D::Error::custom)?;
            return Ok(Self::Link(link));
        }
        Ok(
            match serde_json::from_value(value).map_err(D::Error::custom)? {
                Reality::DirtlsRealityVision { config } => Self::DirtlsRealityVision { config },
                Reality::RealityVision { config } => Self::RealityVision { config },
            },
        )
    }
}
