use crate::{tls::ClientTls, ws::WsConfig, xhttp::XhttpConfig};
use calibox_adtp::{CarrierKind, ClientConfig, ServerConfig};
use calibox_transport::tls::ServerTls;
use serde::{Deserialize, Deserializer, de::DeserializeOwned, de::Error};
use serde_json::Value;

/// The `transport` of a protocol: any `adtp-*` type with the settings `A`, or one of `T`.
#[derive(Clone, Debug)]
pub enum OrAdtp<T, A> {
    Adtp(Box<A>),
    Other(T),
}

pub type ClientTransport = OrAdtp<StreamTransport<ClientTls>, ClientConfig>;
pub type ServerTransport = OrAdtp<StreamTransport<ServerTls>, ServerConfig>;

const CARRIERS: [(&str, CarrierKind); 5] = [
    ("adtp-udp", CarrierKind::Udp),
    ("adtp-udp-obfs", CarrierKind::UdpObfs),
    ("adtp-udp-quic", CarrierKind::UdpQuic),
    ("adtp-ftcp", CarrierKind::Ftcp),
    ("adtp-ftcp-tls", CarrierKind::FtcpTls),
];

pub trait AdtpSettings: DeserializeOwned + Default {
    fn set_carrier(&mut self, carrier: CarrierKind);
}

impl AdtpSettings for ClientConfig {
    fn set_carrier(&mut self, carrier: CarrierKind) {
        self.carrier = carrier;
    }
}

impl AdtpSettings for ServerConfig {
    fn set_carrier(&mut self, carrier: CarrierKind) {
        self.carrier = carrier;
    }
}

impl<T: Default, A> Default for OrAdtp<T, A> {
    fn default() -> Self {
        Self::Other(T::default())
    }
}

impl<'de, T: DeserializeOwned, A: AdtpSettings> Deserialize<'de> for OrAdtp<T, A> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, bound = "A: AdtpSettings")]
        struct Adtp<A> {
            #[serde(rename = "type")]
            _kind: String,
            #[serde(default)]
            config: Box<A>,
        }

        let value = Value::deserialize(deserializer)?;
        let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
        if !kind.starts_with("adtp-") {
            let other = serde_json::from_value(value).map_err(D::Error::custom)?;
            return Ok(Self::Other(other));
        }
        let Some((_, carrier)) = CARRIERS.into_iter().find(|(name, _)| *name == kind) else {
            let names = CARRIERS.map(|(name, _)| name).join(", ");
            let message = format!("unknown transport.type {kind}, expected one of {names}");
            return Err(D::Error::custom(message));
        };
        let mut adtp: Adtp<A> = serde_json::from_value(value).map_err(D::Error::custom)?;
        adtp.config.set_carrier(carrier);
        Ok(Self::Adtp(adtp.config))
    }
}

/// The types that run over a TCP connection. `T` is [`ClientTls`] or [`ServerTls`].
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
#[serde(bound = "T: Deserialize<'de>")]
pub enum StreamTransport<T> {
    Tcp {
        #[serde(default)]
        config: EmptyConfig,
    },
    Tls {
        config: Option<Box<T>>,
    },
    Ws {
        #[serde(default)]
        config: WsConfig,
    },
    Wss {
        config: Option<Box<WssConfig<T>>>,
    },
    Xhttp {
        #[serde(default)]
        config: Box<XhttpConfig<T>>,
    },
}

impl<T> Default for StreamTransport<T> {
    fn default() -> Self {
        Self::Tcp {
            config: EmptyConfig {},
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyConfig {}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WssConfig<T> {
    path: Option<String>,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
    max_early_data: Option<usize>,
    early_data_header_name: Option<String>,
    tls: Option<T>,
}

impl<T> Default for WssConfig<T> {
    fn default() -> Self {
        Self {
            path: None,
            headers: Default::default(),
            max_early_data: None,
            early_data_header_name: None,
            tls: None,
        }
    }
}

impl<T> WssConfig<T> {
    pub(crate) fn split(self) -> (WsConfig, Option<T>) {
        let ws = WsConfig {
            path: self.path,
            headers: self.headers,
            max_early_data: self.max_early_data,
            early_data_header_name: self.early_data_header_name,
        };
        (ws, self.tls)
    }
}

pub(crate) fn xhttp_alpn() -> Vec<String> {
    vec!["h2".to_owned(), "http/1.1".to_owned()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_adtp_type_sets_its_carrier() {
        let parse = |value| serde_json::from_value::<ClientTransport>(value);
        let known = calibox_config::ADTP.iter().map(|t| t.name);
        assert!(known.eq(CARRIERS.map(|(name, _)| name)));
        for (name, carrier) in CARRIERS {
            let Ok(OrAdtp::Adtp(config)) = parse(json!({ "type": name })) else {
                panic!("{name}");
            };
            assert_eq!(config.carrier, carrier);
        }
        for good in ["tcp", "tls", "ws", "wss", "xhttp"] {
            assert!(matches!(
                parse(json!({ "type": good })),
                Ok(OrAdtp::Other(_))
            ));
        }
        for bad in [
            json!({}),
            json!({ "type": "adtp" }),
            json!({ "type": "adtp-tcp" }),
            json!({ "type": "adtp-udp", "extra": 1 }),
            json!({ "type": "adtp-udp", "config": { "extra": 1 } }),
            json!({ "type": "adtp-ftcp", "config": { "look": "tls" } }),
            json!({ "type": "adtp-ftcp-tls", "config": { "look": "tls" } }),
            json!({ "type": "tcp", "config": { "extra": 1 } }),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }
}
