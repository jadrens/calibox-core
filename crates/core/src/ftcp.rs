//! How `adtp-ftcp` makes its Fake-TCP: `transport.config.ftcp-mode`.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

use crate::privilege::Capabilities;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FtcpMode {
    /// Raw sockets.
    Raw,
    /// The kernel driver of this system.
    Driver,
    /// A TUN device with NAT.
    Tun,
}

impl FtcpMode {
    /// From cheap to expensive. Only `raw` sends and receives in batches, and packets of `tun`
    /// also pass the kernel's forwarding and NAT.
    pub const ALL: [Self; 3] = [Self::Raw, Self::Driver, Self::Tun];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Driver => "driver",
            Self::Tun => "tun",
        }
    }

    /// What it needs, as shown to the user.
    pub const fn needs(self, caps: &Capabilities) -> &'static [&'static str] {
        match self {
            Self::Driver if caps.windows_ftcp && caps.net_admin => {
                &["WinDivert or ftcp-win.sys next to calibox-core.exe"]
            }
            Self::Driver if caps.windows_ftcp => &["administrator rights"],
            _ if caps.windows_ftcp => &["Linux"],
            Self::Raw => &["CAP_NET_RAW", "CAP_NET_ADMIN"],
            Self::Driver => &["CAP_BPF", "CAP_NET_ADMIN"],
            Self::Tun => &["CAP_NET_ADMIN", "/dev/net/tun"],
        }
    }

    pub const fn available(self, caps: &Capabilities) -> bool {
        match self {
            Self::Raw => caps.can_adtp_ftcp_raw(),
            Self::Driver => caps.can_adtp_ftcp_driver(),
            Self::Tun => caps.can_adtp_ftcp_tun(),
        }
    }
}

impl std::fmt::Display for FtcpMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// `auto`, one mode, or a list of modes to try in this order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum FtcpModes {
    #[default]
    Auto,
    List(Vec<FtcpMode>),
}

impl FtcpModes {
    pub fn candidates(&self) -> &[FtcpMode] {
        match self {
            Self::Auto => &FtcpMode::ALL,
            Self::List(modes) => modes,
        }
    }

    pub fn contains(&self, mode: FtcpMode) -> bool {
        self.candidates().contains(&mode)
    }

    pub fn is_only(&self, mode: FtcpMode) -> bool {
        self.candidates() == [mode]
    }
}

impl From<FtcpMode> for FtcpModes {
    fn from(mode: FtcpMode) -> Self {
        Self::List(vec![mode])
    }
}

impl Serialize for FtcpModes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::List(modes) => match modes[..] {
                [mode] => serializer.serialize_str(mode.name()),
                _ => serializer.collect_seq(modes.iter().map(|m| m.name())),
            },
        }
    }
}

impl<'de> Deserialize<'de> for FtcpModes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        fn parse<E: Error>(name: &str) -> Result<FtcpMode, E> {
            let mut modes = FtcpMode::ALL.into_iter();
            modes.find(|m| m.name() == name).ok_or_else(|| {
                E::custom(format!(
                    "unknown ftcp-mode '{name}', expected raw, driver or tun"
                ))
            })
        }

        #[derive(Deserialize)]
        #[serde(
            untagged,
            expecting = "ftcp-mode must be auto, raw, driver, tun or a list"
        )]
        enum Wire {
            One(String),
            Several(Vec<String>),
        }

        let names = match Wire::deserialize(deserializer)? {
            Wire::One(name) if name == "auto" => return Ok(Self::Auto),
            Wire::One(name) => return Ok(parse::<D::Error>(&name)?.into()),
            Wire::Several(names) => names,
        };
        let mut modes = Vec::with_capacity(names.len());
        for name in &names {
            if name == "auto" {
                return Err(D::Error::custom("'auto' cannot be in a list of ftcp-mode"));
            }
            let mode = parse::<D::Error>(name)?;
            if modes.contains(&mode) {
                return Err(D::Error::custom(format!("ftcp-mode lists '{mode}' twice")));
            }
            modes.push(mode);
        }
        if modes.is_empty() {
            return Err(D::Error::custom("the list of ftcp-mode is empty"));
        }
        Ok(Self::List(modes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use FtcpMode::*;
    use serde_json::json;

    #[test]
    fn takes_auto_one_mode_or_a_list() {
        for (value, modes, candidates) in [
            (json!("auto"), FtcpModes::Auto, &[Raw, Driver, Tun][..]),
            (json!("driver"), Driver.into(), &[Driver]),
            (
                json!(["tun", "raw"]),
                FtcpModes::List(vec![Tun, Raw]),
                &[Tun, Raw],
            ),
        ] {
            let parsed: FtcpModes = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(parsed, modes);
            assert_eq!(parsed.candidates(), candidates);
            assert_eq!(serde_json::to_value(parsed).unwrap(), value);
        }
        assert_eq!(FtcpModes::default(), FtcpModes::Auto);
    }

    #[test]
    fn rejects_everything_else() {
        for (value, expected) in [
            (json!([]), "empty"),
            (json!(["raw", "raw"]), "twice"),
            (json!(["raw", "auto"]), "cannot be in a list"),
            (json!("ebpf"), "expected raw, driver or tun"),
            (json!(["raw", "udp"]), "expected raw, driver or tun"),
            (json!(1), "must be auto"),
            (json!(null), "must be auto"),
        ] {
            let error = serde_json::from_value::<FtcpModes>(value.clone()).unwrap_err();
            assert!(error.to_string().contains(expected), "{value}: {error}");
        }
    }
}
