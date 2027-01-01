//! What the rest of the core has to know about each protocol and ADTP transport. Code that is not
//! about one protocol asks these tables instead of comparing names.
use std::path::Path;

use anyhow::Result;
use serde_json::{Map, Value};

use crate::{paths, users::Login};

type Options = Map<String, Value>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Direct,
    Reject,
    /// Speaks a protocol with another machine.
    Proxy,
}

/// What a protocol runs over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
    /// Both at once. `allow-tcp` and `allow-udp` turn one of them off.
    Both,
}

/// The traffic that a node can carry. Each level includes those before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// TCP.
    L4T,
    /// TCP and UDP.
    L4UT,
    /// All IP packets, so also ping.
    L3,
}

impl Level {
    /// What it takes to carry `network`, as the rules call it.
    pub fn needed(network: &str) -> Self {
        match network {
            "tcp" => Self::L4T,
            "udp" => Self::L4UT,
            _ => Self::L3,
        }
    }

    /// How the web API calls it.
    pub fn name(self) -> &'static str {
        match self {
            Self::L4T => "l4t",
            Self::L4UT => "l4ut",
            Self::L3 => "l3",
        }
    }
}

pub struct Protocol {
    /// The value of `type`.
    pub name: &'static str,
    /// How the dashboard calls it.
    pub label: &'static str,
    pub role: Role,
    pub network: Network,
    pub level: Level,
    /// Whether `allow-udp: false` leaves only TCP.
    pub optional_udp: bool,
    /// Whether `transport.type` can be one of [`ADTP`].
    pub adtp: bool,
    /// A proxy for programs on this machine or in the LAN.
    pub local_proxy: bool,
    /// Where the dashboard finds the port of such an inbound.
    pub port_key: Option<&'static str>,
    /// How a `user` reference becomes credentials.
    pub(crate) login: Option<Login>,
    /// Whether the protocol encrypts by itself, without TLS around it.
    pub(crate) encrypts: fn(&Options) -> bool,
    /// Makes file paths relative to the folder of the config.
    pub(crate) resolve_paths: fn(&Path, &mut Options) -> Result<()>,
}

const fn proxy(name: &'static str, label: &'static str) -> Protocol {
    Protocol {
        name,
        label,
        role: Role::Proxy,
        network: Network::Tcp,
        level: Level::L4UT,
        optional_udp: true,
        adtp: false,
        local_proxy: false,
        port_key: None,
        login: None,
        encrypts: |_| false,
        resolve_paths: |_, _| Ok(()),
    }
}

const fn local(name: &'static str, label: &'static str, level: Level) -> Protocol {
    Protocol {
        level,
        optional_udp: false,
        local_proxy: true,
        login: Some(Login::Basic),
        ..proxy(name, label)
    }
}

const fn shadowsocks(name: &'static str) -> Protocol {
    Protocol {
        network: Network::Both,
        adtp: true,
        login: Some(Login::Shadowsocks),
        encrypts: |options| named(options, "cipher", &["none", "plain", "2022-blake3-none"]),
        resolve_paths: paths::shadowsocks,
        ..proxy(name, name)
    }
}

/// Whether `key` names a cipher, and not one of `plain`.
fn named(options: &Options, key: &str, plain: &[&str]) -> bool {
    let name = options.get(key).and_then(Value::as_str).map(str::trim);
    name.is_some_and(|n| !n.is_empty() && !plain.iter().any(|p| n.eq_ignore_ascii_case(p)))
}

pub static PROTOCOLS: &[Protocol] = &[
    Protocol {
        role: Role::Direct,
        level: Level::L3,
        optional_udp: false,
        ..proxy("direct", "Direct")
    },
    Protocol {
        role: Role::Direct,
        level: Level::L3,
        optional_udp: false,
        ..proxy("direct-lab", "DirectLab")
    },
    Protocol {
        role: Role::Reject,
        level: Level::L4T,
        optional_udp: false,
        ..proxy("reject", "Reject")
    },
    Protocol {
        port_key: Some("port"),
        ..local("http", "Http", Level::L4T)
    },
    local("https", "Http", Level::L4T),
    Protocol {
        port_key: Some("socks-port"),
        ..local("socks5", "Socks5", Level::L4UT)
    },
    Protocol {
        port_key: Some("mixed-port"),
        ..local("mixed", "Mixed", Level::L4UT)
    },
    Protocol {
        network: Network::Both,
        port_key: Some("tproxy-port"),
        ..proxy("tproxy", "TProxy")
    },
    shadowsocks("ss"),
    shadowsocks("ss2022"),
    Protocol {
        adtp: true,
        login: Some(Login::Vless),
        encrypts: |options| named(options, "encryption", &["none"]),
        resolve_paths: paths::vless,
        ..proxy("vless", "VLESS")
    },
    Protocol {
        level: Level::L3,
        adtp: true,
        login: Some(Login::Vless),
        resolve_paths: paths::vless,
        ..proxy("lfp", "LFP")
    },
    Protocol {
        network: Network::Udp,
        login: Some(Login::Hy2),
        encrypts: |_| true,
        resolve_paths: paths::hy2,
        ..proxy("hy2", "Hysteria2")
    },
    Protocol {
        network: Network::Udp,
        login: Some(Login::Tuic),
        encrypts: |_| true,
        resolve_paths: paths::tls_node,
        ..proxy("tuic", "TUIC")
    },
    Protocol {
        login: Some(Login::Password),
        encrypts: |_| true,
        resolve_paths: paths::tls_node,
        ..proxy("anytls", "AnyTLS")
    },
    Protocol {
        network: Network::Both,
        login: Some(Login::Basic),
        encrypts: |options| !options.contains_key("users"),
        resolve_paths: paths::naive,
        ..proxy("naive", "Naive")
    },
    Protocol {
        login: Some(Login::Sudoku),
        encrypts: |_| true,
        resolve_paths: paths::tls_node,
        ..proxy("sudoku", "Sudoku")
    },
    Protocol {
        network: Network::Udp,
        login: Some(Login::Password),
        encrypts: |_| true,
        resolve_paths: paths::tsubasa,
        ..proxy("tsubasa", "Tsubasa")
    },
    Protocol {
        level: Level::L3,
        network: Network::Udp,
        encrypts: |_| true,
        resolve_paths: paths::dns,
        ..proxy("wireguard", "WireGuard")
    },
    Protocol {
        level: Level::L3,
        encrypts: |_| true,
        resolve_paths: paths::tailscale,
        ..proxy("tailscale", "Tailscale")
    },
];

impl Protocol {
    pub fn find(name: &str) -> Option<&'static Self> {
        PROTOCOLS.iter().find(|p| p.name == name)
    }
}

pub struct AdtpTransport {
    /// The value of `transport.type`.
    pub name: &'static str,
    /// Whether the packets look like TCP. Then `ftcp-mode` says how, and whether a listener
    /// also occupies the UDP port.
    pub fake_tcp: bool,
    /// Whether the Fake-TCP connection is disguised as a Chrome TLS 1.3 session (`adtp-ftcp-tls`).
    pub tls: bool,
}

const fn adtp(name: &'static str, fake_tcp: bool, tls: bool) -> AdtpTransport {
    AdtpTransport {
        name,
        fake_tcp,
        tls,
    }
}

pub static ADTP: &[AdtpTransport] = &[
    adtp("adtp-udp", false, false),
    adtp("adtp-udp-obfs", false, false),
    adtp("adtp-udp-quic", false, false),
    adtp("adtp-ftcp", true, false),
    adtp("adtp-ftcp-tls", true, true),
];

impl AdtpTransport {
    pub fn find(name: &str) -> Option<&'static Self> {
        ADTP.iter().find(|t| t.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique() {
        for (index, protocol) in PROTOCOLS.iter().enumerate() {
            let first = PROTOCOLS.iter().position(|p| p.name == protocol.name);
            assert_eq!(first, Some(index), "{}", protocol.name);
        }
        for (index, transport) in ADTP.iter().enumerate() {
            let first = ADTP.iter().position(|t| t.name == transport.name);
            assert_eq!(first, Some(index), "{}", transport.name);
        }
    }

    #[test]
    fn levels_include_those_before() {
        for (network, level) in [
            ("tcp", Level::L4T),
            ("udp", Level::L4UT),
            ("icmp", Level::L3),
        ] {
            assert_eq!(Level::needed(network), level);
        }
        assert!(Level::L4T < Level::L4UT && Level::L4UT < Level::L3);
    }
}
