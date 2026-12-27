use serde::{Deserialize, Deserializer, de::DeserializeOwned, de::Error};
use serde_json::{Map, Value};

use super::Tfo;

/// A `transport` setting whose `config` also takes `tfo`.
///
/// ADTP and external plugins do not get it, because their connections are not made here. The
/// Fake-TCP carriers of ADTP have an option of the same name in their own configuration.
#[derive(Clone, Debug, Default)]
pub struct WithTfo<T> {
    pub tfo: Tfo,
    pub kind: T,
}

impl<T> From<T> for WithTfo<T> {
    fn from(kind: T) -> Self {
        let tfo = Tfo::Off;
        Self { tfo, kind }
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for WithTfo<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut transport = Map::deserialize(deserializer)?;
        let kind = transport.get("type").and_then(Value::as_str);
        let own_tcp = kind.is_some_and(|k| !k.starts_with("adtp-") && k != "tcp-plug-sip003");
        let mut tfo = Tfo::Off;
        if own_tcp
            && let Some(Value::Object(config)) = transport.get_mut("config")
            && let Some(value) = config.remove("tfo")
        {
            tfo = Tfo::deserialize(value)
                .map_err(|error| D::Error::custom(format!("transport.config: {error}")))?;
            if config.is_empty() {
                transport.remove("config");
            }
        }
        let kind = serde_json::from_value(Value::Object(transport)).map_err(D::Error::custom)?;
        Ok(Self { tfo, kind })
    }
}
