use serde::{Deserialize, Deserializer, de::DeserializeOwned, de::Error};
use serde_json::{Map, Value};

/// A `transport` setting whose `config` also takes `enable-tfo`.
///
/// ADTP and external plugins do not get it, because their connections are not made here. The
/// Fake-TCP carriers of ADTP have an option of the same name in their own configuration.
#[derive(Clone, Debug, Default)]
pub struct WithTfo<T> {
    pub tfo: bool,
    pub kind: T,
}

impl<T> From<T> for WithTfo<T> {
    fn from(kind: T) -> Self {
        Self { tfo: false, kind }
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for WithTfo<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut transport = Map::deserialize(deserializer)?;
        let kind = transport.get("type").and_then(Value::as_str);
        let own_tcp = kind.is_some_and(|k| !k.starts_with("adtp-") && k != "tcp-plug-sip003");
        let mut tfo = false;
        if own_tcp
            && let Some(Value::Object(config)) = transport.get_mut("config")
            && let Some(value) = config.remove("enable-tfo")
        {
            tfo = value
                .as_bool()
                .ok_or_else(|| D::Error::custom("transport.config.enable-tfo must be a boolean"))?;
            if config.is_empty() {
                transport.remove("config");
            }
        }
        let kind = serde_json::from_value(Value::Object(transport)).map_err(D::Error::custom)?;
        Ok(Self { tfo, kind })
    }
}
