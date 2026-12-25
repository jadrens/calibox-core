//! What the rest of the core has to know about each protocol and ADTP transport. Code that is not
//! about one protocol asks these tables instead of comparing names.
use std::path::Path;

use anyhow::Result;
use calibox_transport::privilege::Capabilities;
use serde_json::{Map, Value};

use crate::{AdtpFtcpPolicy, ResolvedOnUnprivileged, paths, users::Login};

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
    /// Both at once. `enable-tcp` and `enable-udp` turn one of them off.
    Both,
}

/// Whether a protocol can carry UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Udp {
    Never,
    Always,
    /// Unless `enable-udp` is false.
    Optional,
}

pub struct Protocol {
    /// The value of `type`.
    pub name: &'static str,
    /// How the dashboard calls it.
    pub label: &'static str,
    pub role: Role,
    pub network: Network,
    pub udp: Udp,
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
        udp: Udp::Optional,
        adtp: false,
        local_proxy: false,
        port_key: None,
        login: None,
        encrypts: |_| false,
        resolve_paths: |_, _| Ok(()),
    }
}

const fn local(name: &'static str, label: &'static str, udp: Udp) -> Protocol {
    Protocol {
        udp,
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
        udp: Udp::Always,
        ..proxy("direct", "Direct")
    },
    Protocol {
        role: Role::Direct,
        udp: Udp::Always,
        ..proxy("direct-lab", "DirectLab")
    },
    Protocol {
        role: Role::Reject,
        udp: Udp::Never,
        ..proxy("reject", "Reject")
    },
    Protocol {
        port_key: Some("port"),
        ..local("http", "Http", Udp::Never)
    },
    local("https", "Http", Udp::Never),
    Protocol {
        port_key: Some("socks-port"),
        ..local("socks5", "Socks5", Udp::Always)
    },
    Protocol {
        port_key: Some("mixed-port"),
        ..local("mixed", "Mixed", Udp::Always)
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
        network: Network::Udp,
        login: Some(Login::Hy2),
        encrypts: |_| true,
        resolve_paths: paths::hy2,
        ..proxy("hy2", "Hysteria2")
    },
    Protocol {
        network: Network::Udp,
        encrypts: |_| true,
        ..proxy("tsubasa", "Tsubasa")
    },
    Protocol {
        network: Network::Udp,
        encrypts: |_| true,
        resolve_paths: paths::dns,
        ..proxy("wireguard", "WireGuard")
    },
    Protocol {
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
    /// Which ports a listener occupies.
    pub tcp: bool,
    pub udp: bool,
    pub privilege: Option<Privilege>,
}

pub struct Privilege {
    /// Shown to the user.
    pub needs: &'static [&'static str],
    pub available: fn(&Capabilities) -> bool,
    /// What to do when it is not available.
    pub policy: fn(&ResolvedOnUnprivileged) -> &AdtpFtcpPolicy,
}

const fn over_udp(name: &'static str) -> AdtpTransport {
    AdtpTransport {
        name,
        tcp: false,
        udp: true,
        privilege: None,
    }
}

pub static ADTP: &[AdtpTransport] = &[
    over_udp("adtp-udp"),
    over_udp("adtp-udp-obfs"),
    over_udp("adtp-udp-quic"),
    AdtpTransport {
        name: "adtp-ftcp-driver",
        tcp: true,
        udp: true,
        privilege: Some(Privilege {
            needs: &["CAP_BPF", "CAP_NET_ADMIN"],
            available: Capabilities::can_adtp_ftcp_driver,
            policy: |policy| &policy.adtp_ftcp_driver,
        }),
    },
    AdtpTransport {
        name: "adtp-ftcp-tun",
        tcp: true,
        udp: false,
        privilege: Some(Privilege {
            needs: &["CAP_NET_ADMIN", "/dev/net/tun"],
            available: Capabilities::can_adtp_ftcp_tun,
            policy: |policy| &policy.adtp_ftcp_tun,
        }),
    },
    AdtpTransport {
        name: "adtp-ftcp-raw",
        tcp: true,
        udp: false,
        privilege: Some(Privilege {
            needs: &["CAP_NET_RAW", "CAP_NET_ADMIN"],
            available: Capabilities::can_adtp_ftcp_raw,
            policy: |policy| &policy.adtp_ftcp_raw,
        }),
    },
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
}
