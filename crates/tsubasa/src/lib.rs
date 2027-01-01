// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Experimental Rust translation of `AFK-in-RL/tsubasa` v2 Stream Mode.
//!
//! Provides a rateless stripe-based reliable multiplexed stream transport over UDP
//! and FakeTCP with zero single-packet retransmission, two-half GF(2^8) RLNC repair,
//! idempotent `TALLY` feedback, and BBR/limiter-knee rate control.

pub mod autowire;
pub mod cc;
pub mod crypto;
pub mod faketcp;
pub mod fec;
pub mod hellos;
pub mod link;
pub mod mimic;
pub mod mtu;
pub mod obfs;
pub mod pathmemory;
pub mod ports;
pub mod pq;
pub mod sites;
pub mod sizing;
pub mod stream;
pub mod subscribe;
mod tickets;

mod client;
mod server;

use std::net::SocketAddr;

use anyhow::{Result, bail, ensure};
use serde::Deserialize;

pub use client::Outbound;
pub use server::{prepare, prepare_with_interface, serve};

fn enabled() -> bool {
    true
}

/// Outer wire carrier transport (`udp`, `faketcp`, or `auto`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    #[default]
    Udp,
    Faketcp,
    Auto,
}

impl Transport {
    pub fn uses_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Auto)
    }

    pub fn uses_faketcp(self) -> bool {
        matches!(self, Self::Faketcp | Self::Auto)
    }
}

/// Decorative 5-byte outer prefix mode when `obfs` is enabled.
///
/// `Auto` (the default) uses `Plain` over UDP (zero distinctive header) and `Tls`
/// (`0x17 0x03 0x03 | len`) over FakeTCP, matching upstream `313.05`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObfsPrefix {
    #[default]
    Auto,
    None,
    Tls,
}

impl ObfsPrefix {
    pub fn to_mode(self) -> obfs::Mode {
        self.to_mode_for(false)
    }

    pub fn to_mode_for(self, faketcp: bool) -> obfs::Mode {
        match self {
            Self::Auto => {
                if faketcp {
                    obfs::Mode::Tls
                } else {
                    obfs::Mode::Plain
                }
            }
            Self::None => obfs::Mode::Plain,
            Self::Tls => obfs::Mode::Tls,
        }
    }
}

/// Carrier mimicry mode for the outer wire format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LookMode {
    #[default]
    None,
    Quic,
    Tls,
}

/// Optional ClientHello shape hint (`browser` skips 310/312 one-key discovery on first contact).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HelloMode {
    Browser,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct User {
    #[serde(default)]
    pub name: Option<String>,
    pub password: String,
}

/// What goes beyond the Tsubasa protocol. Both ends need it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Ext {
    /// Later connections send data with their first packet.
    #[serde(default)]
    pub send_earlydata: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub obfs: bool,
    #[serde(default)]
    pub obfs_prefix: ObfsPrefix,
    #[serde(default)]
    pub look: LookMode,
    #[serde(default = "enabled")]
    pub pq: bool,
    #[serde(default = "enabled")]
    pub tail_repair: bool,
    #[serde(default = "enabled", rename = "allow-udp")]
    pub allow_udp: bool,
    #[serde(default)]
    pub max_rate: Option<String>,
    #[serde(default)]
    pub conn_window: Option<u64>,
    #[serde(default)]
    pub stream_window: Option<u64>,
    #[serde(default)]
    pub idle_timeout: Option<u64>,
    #[serde(default)]
    pub mtu: Option<usize>,
    #[serde(default)]
    pub window: Option<String>,
    #[serde(default)]
    pub policy: sizing::Policy,
    #[serde(default)]
    pub send_buffer: Option<usize>,
    #[serde(default)]
    pub max_streams: Option<usize>,
    #[serde(default)]
    pub keepalive: Option<u64>,
    #[serde(default)]
    pub autotune: Option<u64>,
    #[serde(default)]
    pub report_interval: Option<u64>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default)]
    pub look_site: Option<String>,
    #[serde(default)]
    pub workers: Option<usize>,
    #[serde(default)]
    pub carry_listen: Option<String>,
    #[serde(default)]
    pub carry_password: Option<String>,
    #[serde(default)]
    pub ext: Ext,
}

impl Default for Inbound {
    fn default() -> Self {
        Self {
            password: None,
            users: Vec::new(),
            transport: Transport::Udp,
            obfs: false,
            obfs_prefix: ObfsPrefix::Auto,
            look: LookMode::None,
            pq: true,
            tail_repair: true,
            allow_udp: true,
            max_rate: None,
            conn_window: None,
            stream_window: None,
            idle_timeout: None,
            mtu: None,
            window: None,
            policy: sizing::Policy::Auto,
            send_buffer: None,
            max_streams: None,
            keepalive: None,
            autotune: None,
            report_interval: None,
            ports: None,
            look_site: None,
            workers: None,
            carry_listen: None,
            carry_password: None,
            ext: Ext::default(),
        }
    }
}

impl Inbound {
    pub fn check(&self) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        ensure!(
            self.transport == Transport::Udp,
            "tsubasa inbound transport={:?} is only supported on Linux (refusing to fall back to UDP)",
            self.transport
        );

        let mut seen = std::collections::HashSet::new();
        let mut count = 0usize;
        if let Some(pw) = &self.password {
            ensure!(!pw.is_empty(), "tsubasa inbound password must not be empty");
            ensure!(seen.insert(pw.as_str()), "duplicate tsubasa password");
            count += 1;
        }
        for u in &self.users {
            ensure!(
                !u.password.is_empty(),
                "tsubasa user password must not be empty"
            );
            ensure!(
                seen.insert(u.password.as_str()),
                "duplicate tsubasa user password"
            );
            count += 1;
        }
        ensure!(
            count > 0,
            "tsubasa inbound requires password or at least one user"
        );
        ensure!(
            !(self.look != LookMode::None && self.obfs),
            "tsubasa inbound cannot combine look={:?} with obfs=true",
            self.look
        );
        ensure!(
            !(self.look == LookMode::Tls && self.transport == Transport::Udp),
            "tsubasa inbound look=tls requires transport=faketcp or transport=auto"
        );
        if let Some(r) = &self.max_rate {
            let _ = parse_rate_bps(r)?;
        }
        if let Some(w) = self.conn_window {
            ensure!(w >= 64 * 1024, "tsubasa conn-window must be >= 65536");
        }
        if let Some(w) = self.stream_window {
            ensure!(w >= 16 * 1024, "tsubasa stream-window must be >= 16384");
        }
        if let Some(t) = self.idle_timeout {
            ensure!(t >= 5, "tsubasa idle-timeout must be >= 5 seconds");
        }
        if let Some(mtu) = self.mtu {
            ensure!(
                (576..=sizing::MAX_UDP_PAYLOAD).contains(&mtu),
                "tsubasa mtu must be in 576..={}",
                sizing::MAX_UDP_PAYLOAD
            );
        }
        if let Some(win) = &self.window {
            let _ = sizing::parse_window(win)?;
        }
        if let Some(sb) = self.send_buffer {
            ensure!(sb >= 16_384, "tsubasa send-buffer must be >= 16384");
        }
        if let Some(ms) = self.max_streams {
            ensure!(ms >= 1, "tsubasa max-streams must be >= 1");
        }
        if let Some(workers) = self.workers {
            ensure!(
                (1..=64).contains(&workers),
                "tsubasa workers must be in 1..=64"
            );
        }
        if let Some(ports_spec) = &self.ports {
            let _ = ports::parse_port_range(ports_spec)?;
        }
        if let Some(site) = &self.look_site {
            let _ = link::parse_host_port(site)?;
        }
        match (&self.carry_listen, &self.carry_password) {
            (Some(addr), Some(pw)) => {
                ensure!(
                    !addr.trim().is_empty(),
                    "tsubasa carry-listen must not be empty"
                );
                ensure!(!pw.is_empty(), "tsubasa carry-password must not be empty");
                if addr.parse::<SocketAddr>().is_err() {
                    let _ = link::parse_host_port(addr)?;
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!("tsubasa carry-listen and carry-password must both be set");
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Returns `(name, password)` list for all configured credentials.
    pub fn credentials(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(pw) = &self.password {
            out.push(("default".to_owned(), pw.clone()));
        }
        for (idx, u) in self.users.iter().enumerate() {
            let name = u
                .name
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("user-{idx}"));
            out.push((name, u.password.clone()));
        }
        out
    }

    pub fn max_rate_bps(&self) -> Result<Option<f64>> {
        self.max_rate.as_deref().map(parse_rate_bps).transpose()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub servers: Vec<String>,
    pub password: String,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub obfs: bool,
    #[serde(default)]
    pub obfs_prefix: ObfsPrefix,
    #[serde(default)]
    pub look: LookMode,
    #[serde(default)]
    pub look_name: Option<String>,
    #[serde(default)]
    pub hello: Option<HelloMode>,
    #[serde(default = "enabled")]
    pub pq: bool,
    #[serde(default = "enabled")]
    pub tail_repair: bool,
    #[serde(default = "enabled", rename = "allow-udp")]
    pub allow_udp: bool,
    #[serde(default)]
    pub max_rate: Option<String>,
    #[serde(default)]
    pub conn_window: Option<u64>,
    #[serde(default)]
    pub stream_window: Option<u64>,
    #[serde(default)]
    pub idle_timeout: Option<u64>,
    #[serde(default)]
    pub mtu: Option<usize>,
    #[serde(default)]
    pub window: Option<String>,
    #[serde(default)]
    pub policy: sizing::Policy,
    #[serde(default)]
    pub calibrate: bool,
    #[serde(default = "enabled")]
    pub pmtu: bool,
    #[serde(default)]
    pub paths: Option<usize>,
    #[serde(default)]
    pub hop: Option<u64>,
    #[serde(default)]
    pub send_buffer: Option<usize>,
    #[serde(default)]
    pub max_streams: Option<usize>,
    #[serde(default)]
    pub keepalive: Option<u64>,
    #[serde(default)]
    pub autotune: Option<u64>,
    #[serde(default)]
    pub report_interval: Option<u64>,
    #[serde(default)]
    pub via: Option<String>,
    #[serde(default)]
    pub via_password: Option<String>,
    #[serde(default)]
    pub ext: Ext,
}

impl Default for Proxy {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 0,
            servers: Vec::new(),
            password: String::new(),
            transport: Transport::Udp,
            obfs: false,
            obfs_prefix: ObfsPrefix::Auto,
            look: LookMode::None,
            look_name: None,
            hello: None,
            pq: true,
            tail_repair: true,
            allow_udp: true,
            max_rate: None,
            conn_window: None,
            stream_window: None,
            idle_timeout: None,
            mtu: None,
            window: None,
            policy: sizing::Policy::Auto,
            calibrate: false,
            pmtu: true,
            paths: None,
            hop: None,
            send_buffer: None,
            max_streams: None,
            keepalive: None,
            autotune: None,
            report_interval: None,
            via: None,
            via_password: None,
            ext: Ext::default(),
        }
    }
}

impl Proxy {
    pub fn check(&self) -> Result<()> {
        #[cfg(not(any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
        ensure!(
            self.transport == Transport::Udp,
            "tsubasa outbound transport={:?} is only supported on Linux and Windows x86_64",
            self.transport
        );

        ensure!(!self.server.trim().is_empty(), "tsubasa server is required");
        ensure!(self.port != 0, "tsubasa port must be nonzero");
        ensure!(
            !self.password.is_empty(),
            "tsubasa outbound password must not be empty"
        );
        ensure!(
            !(self.look != LookMode::None && self.obfs),
            "tsubasa outbound cannot combine look={:?} with obfs=true",
            self.look
        );
        ensure!(
            !(self.look == LookMode::Tls && self.transport != Transport::Faketcp),
            "tsubasa outbound look=tls requires transport=faketcp"
        );
        for addr in &self.servers {
            let _ = link::parse_host_port(addr)?;
        }
        if let Some(r) = &self.max_rate {
            let _ = parse_rate_bps(r)?;
        }
        if let Some(w) = self.conn_window {
            ensure!(w >= 64 * 1024, "tsubasa conn-window must be >= 65536");
        }
        if let Some(w) = self.stream_window {
            ensure!(w >= 16 * 1024, "tsubasa stream-window must be >= 16384");
        }
        if let Some(t) = self.idle_timeout {
            ensure!(t >= 5, "tsubasa idle-timeout must be >= 5 seconds");
        }
        if let Some(mtu) = self.mtu {
            ensure!(
                (576..=sizing::MAX_UDP_PAYLOAD).contains(&mtu),
                "tsubasa mtu must be in 576..={}",
                sizing::MAX_UDP_PAYLOAD
            );
        }
        if let Some(win) = &self.window {
            let _ = sizing::parse_window(win)?;
        }
        if let Some(paths) = self.paths {
            ensure!(
                (1..=crypto::MAX_PATHS).contains(&paths),
                "tsubasa paths must be in 1..={}",
                crypto::MAX_PATHS
            );
        }
        if let Some(sb) = self.send_buffer {
            ensure!(sb >= 16_384, "tsubasa send-buffer must be >= 16384");
        }
        if let Some(ms) = self.max_streams {
            ensure!(ms >= 1, "tsubasa max-streams must be >= 1");
        }
        match (&self.via, &self.via_password) {
            (Some(addr), Some(pw)) => {
                let _ = link::parse_host_port(addr)?;
                ensure!(!pw.is_empty(), "tsubasa via-password must not be empty");
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!("tsubasa via and via-password must both be set");
            }
            (None, None) => {}
        }
        Ok(())
    }

    pub fn max_rate_bps(&self) -> Result<Option<f64>> {
        self.max_rate.as_deref().map(parse_rate_bps).transpose()
    }
}

/// Converts a parsed `tsubasa://` share-link configuration into a validated [`Proxy`].
pub fn from_link_config(cfg: &subscribe::LinkConfig) -> Result<Proxy> {
    let transport = match cfg.transport.trim().to_ascii_lowercase().as_str() {
        "" | "udp" => Transport::Udp,
        "faketcp" => Transport::Faketcp,
        "faketcp-auto" | "auto" => Transport::Auto,
        other => bail!("tsubasa: unsupported transport {other:?}"),
    };
    let obfs_prefix = match cfg.obfs_prefix.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => ObfsPrefix::Auto,
        "none" => ObfsPrefix::None,
        "tls" => ObfsPrefix::Tls,
        other => bail!("tsubasa: unsupported obfs prefix {other:?}"),
    };
    let look = match cfg.look.trim().to_ascii_lowercase().as_str() {
        "" | "none" => LookMode::None,
        "quic" => LookMode::Quic,
        "tls" => LookMode::Tls,
        other => bail!("tsubasa: unsupported look mode {other:?}"),
    };
    let hello = match cfg.hello.trim().to_ascii_lowercase().as_str() {
        "" => None,
        "browser" => Some(HelloMode::Browser),
        other => bail!("tsubasa: unsupported hello mode {other:?}"),
    };
    let policy = match cfg.policy.as_deref() {
        Some(raw) if !raw.trim().is_empty() => raw.parse::<sizing::Policy>()?,
        _ => sizing::Policy::Auto,
    };
    // Where a link names ports the session goes to those and to no other.
    let port = match cfg.ports.first() {
        Some(&first) if !cfg.ports.contains(&cfg.port) => first,
        _ => cfg.port,
    };
    let mut servers = Vec::new();
    for &p in &cfg.ports {
        if p != port && p != 0 {
            servers.push(link::format_host_port(&cfg.host, p));
        }
    }
    let proxy = Proxy {
        server: cfg.host.clone(),
        port,
        servers,
        password: cfg.password.clone(),
        transport,
        obfs: cfg.obfs && look == LookMode::None,
        obfs_prefix,
        look,
        look_name: (!cfg.look_name.is_empty()).then(|| cfg.look_name.clone()),
        hello,
        pq: cfg.pq || look != LookMode::None,
        mtu: cfg.mtu,
        window: cfg.window.clone(),
        policy,
        ..Proxy::default()
    };
    proxy.check()?;
    Ok(proxy)
}

/// Parses a human-readable rate string like `"100M"`, `"50Mbps"`, `"1G"`, `"500K"`,
/// returning **bytes per second** (matching tsubasa `-max-rate`, which is bits/s).
pub fn parse_rate_bps(raw: &str) -> Result<f64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty rate");
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..split]
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid rate number: {raw}"))?;
    ensure!(num.is_finite() && num > 0.0, "rate must be positive: {raw}");
    let suffix = s[split..].trim().to_ascii_lowercase();
    let bits_per_sec = match suffix.as_str() {
        "" | "b" | "bps" => num,
        "k" | "kb" | "kbps" | "kbit" | "kbit/s" => num * 1_000.0,
        "m" | "mb" | "mbps" | "mbit" | "mbit/s" => num * 1_000_000.0,
        "g" | "gb" | "gbps" | "gbit" | "gbit/s" => num * 1_000_000_000.0,
        other => bail!("unknown rate suffix '{other}' in '{raw}'"),
    };
    Ok(bits_per_sec / 8.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        CAP_ANY_CUT, CAP_DATAGRAM, CAP_PQ, CAP_STREAM, CAP_TWO_KEYS, CAPABILITIES, Psk,
        ReplayCache, client_hello,
    };
    use crate::hellos::Hellos;
    use crate::mimic::{
        MimicAcceptor, MimicDialer, MimicOutcome, SegAcceptor, SegClient, SegFrom, SegVerdict,
        Shape, TLS_SEGMENT,
    };

    // Upstream capability sets for 310.34 and 312.25 peers.
    const CAPS_310: u64 = CAP_PQ | CAP_STREAM | CAP_DATAGRAM;
    const CAPS_312: u64 = CAP_PQ | CAP_STREAM | CAP_DATAGRAM | (1 << 12) | (1 << 15);

    #[test]
    fn capability_negotiation_with_310_312_and_313_peers() {
        let psk = Psk::from_raw([0x61; 32]);
        let cache = ReplayCache::new();
        let hellos = Hellos::new();

        // 1. Plain handshake: new capabilities activate only when both ends announce them.
        for (label, peer_caps) in [("310", CAPS_310), ("312", CAPS_312)] {
            let init = client_hello(&psk, CAPABILITIES).unwrap();
            let (resp, srv) = cache.accept_init(&psk, &init.bytes, peer_caps).unwrap();
            let cli = init.state.finish(&resp).unwrap();

            assert!(
                !cli.has_cap(CAP_TWO_KEYS),
                "{label}: CAP_TWO_KEYS must not activate"
            );
            assert!(
                !cli.has_cap(CAP_ANY_CUT),
                "{label}: CAP_ANY_CUT must not activate"
            );
            assert!(
                !cli.has_cap(1 << 12),
                "{label}: unannounced CapBack must not activate"
            );
            assert!(
                !cli.has_cap(1 << 15),
                "{label}: unannounced Cap312 must not activate"
            );
            assert!(!cli.peer_announced(CAP_TWO_KEYS));
            assert!(srv.peer_announced(CAP_TWO_KEYS));
            assert!(srv.peer_announced(CAP_ANY_CUT));

            hellos.answered("legacy.example.com:443", cli.peer_announced(CAP_TWO_KEYS));
            assert!(!hellos.take("legacy.example.com:443", false));
        }

        // 313 <-> 313 plain handshake activates CAP_TWO_KEYS and CAP_ANY_CUT.
        let init_313 = client_hello(&psk, CAPABILITIES).unwrap();
        let (resp_313, srv_313) = cache
            .accept_init(&psk, &init_313.bytes, CAPABILITIES)
            .unwrap();
        let cli_313 = init_313.state.finish(&resp_313).unwrap();
        assert!(cli_313.has_cap(CAP_TWO_KEYS));
        assert!(cli_313.has_cap(CAP_ANY_CUT));
        assert!(srv_313.has_cap(CAP_TWO_KEYS));
        assert!(srv_313.has_cap(CAP_ANY_CUT));
        hellos.answered(
            "edge313.example.com:443",
            cli_313.peer_announced(CAP_TWO_KEYS),
        );
        assert!(hellos.take("edge313.example.com:443", false));

        // 2. QUIC mimic: 313 MimicAcceptor accepts 310/312 one-key and 313 two-key flights;
        //    313 MimicDialer in one-key mode succeeds against simulated 310 and 312 servers.
        let srv_acc_313 = MimicAcceptor::new(vec![psk.clone()], CAPABILITIES, Shape::default());
        for (port, old_caps) in [(31000u16, CAPS_310), (31200u16, CAPS_312)] {
            let peer: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let mut old_dialer = MimicDialer::new_with_mode(
                &psk,
                old_caps,
                "www.example.com",
                Shape::default(),
                true,
            )
            .unwrap();
            let mut accepted = None;
            for pkt in old_dialer.initial_datagrams().unwrap() {
                if let Some(MimicOutcome::Session(out)) =
                    srv_acc_313.on_datagram(peer, &pkt).unwrap()
                {
                    accepted = Some(*out);
                }
            }
            let out = accepted.expect("313 server must accept 310/312 QUIC flight");
            assert!(!out.session.has_cap(CAP_TWO_KEYS));
            assert!(!out.session.has_cap(CAP_ANY_CUT));

            let mut cli_sess = None;
            for pkt in &out.reply_datagrams {
                if let Some((s, _)) = old_dialer.on_datagram(pkt).unwrap() {
                    cli_sess = Some(s);
                }
            }
            let cli_sess = cli_sess.expect("310/312 client must open 313 server reply");
            assert_eq!(cli_sess.id(), out.session.id());

            // Reverse direction: 313 client first-contact (`one_key = true`) -> 310/312 server.
            let old_acc = MimicAcceptor::new(vec![psk.clone()], old_caps, Shape::default());
            let mut new_dialer = MimicDialer::new_with_mode(
                &psk,
                CAPABILITIES,
                "www.example.com",
                Shape::default(),
                true,
            )
            .unwrap();
            let mut srv_out = None;
            for pkt in new_dialer.initial_datagrams().unwrap() {
                if let Some(MimicOutcome::Session(o)) = old_acc.on_datagram(peer, &pkt).unwrap() {
                    srv_out = Some(*o);
                }
            }
            let srv_out = srv_out.expect("310/312 server must accept one-key 313 client");
            let mut got_cli = None;
            for pkt in &srv_out.reply_datagrams {
                if let Some((s, _)) = new_dialer.on_datagram(pkt).unwrap() {
                    got_cli = Some(s);
                }
            }
            let got_cli = got_cli.unwrap();
            assert!(!got_cli.peer_announced(CAP_TWO_KEYS));
            assert!(!got_cli.has_cap(CAP_TWO_KEYS));
        }

        // 3. TLS segment mimic over FakeTCP: 310/312 peers get 1400B-cut 2-slice replies,
        //    while 313 peers with CAP_ANY_CUT get a 1-slice unsplit reply.
        let seg_acc_313 = SegAcceptor::new(vec![psk.clone()], CAPABILITIES);
        for (port, old_caps) in [(31001u16, CAPS_310), (31201u16, CAPS_312)] {
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let mut old_cli =
                SegClient::new(&psk, old_caps, "www.example.com", true, false).unwrap();
            let hello = old_cli.hello();
            assert_eq!(hello.len(), 2);
            assert_eq!(
                seg_acc_313
                    .offer(
                        SegFrom {
                            addr,
                            at: 0,
                            most: TLS_SEGMENT,
                        },
                        &hello[0]
                    )
                    .verdict,
                SegVerdict::Wait
            );
            let offered = seg_acc_313.offer(
                SegFrom {
                    addr,
                    at: hello[0].len() as isize,
                    most: TLS_SEGMENT,
                },
                &hello[1],
            );
            assert_eq!(offered.verdict, SegVerdict::Answered);
            assert_eq!(offered.out.len(), 2);
            assert_eq!(offered.out[0].len(), TLS_SEGMENT);
            let srv_sess = offered.session.unwrap();
            assert!(!srv_sess.has_cap(CAP_ANY_CUT));
            let (cli_sess, _) = old_cli.on_segment(&offered.out[0]).unwrap().unwrap();
            assert_eq!(cli_sess.id(), srv_sess.id());
        }
    }

    #[test]
    fn config_transport_and_look_validation() {
        let proxy = |transport, look| Proxy {
            server: "example.com".into(),
            port: 443,
            password: "example-password".into(),
            transport,
            look,
            ..Proxy::default()
        };
        assert!(proxy(Transport::Udp, LookMode::Tls).check().is_err());
        assert!(proxy(Transport::Auto, LookMode::Tls).check().is_err());

        #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
        {
            proxy(Transport::Faketcp, LookMode::Tls).check().unwrap();
            proxy(Transport::Auto, LookMode::Quic).check().unwrap();
        }
    }

    #[test]
    fn share_link_preserves_explicit_obfs_tls_prefix_on_udp() {
        let link = subscribe::parse_link("tsubasa://secret@198.51.100.10:443?obfs=tls#Node")
            .expect("valid tsubasa share link");
        let proxy = from_link_config(&link).expect("valid proxy from link");
        assert!(proxy.obfs);
        assert_eq!(proxy.transport, Transport::Udp);
        assert_eq!(proxy.obfs_prefix, ObfsPrefix::Tls);
        assert_eq!(proxy.obfs_prefix.to_mode_for(false), obfs::Mode::Tls);

        let auto_link = subscribe::parse_link("tsubasa://secret@198.51.100.10:443?obfs=1#Auto")
            .expect("valid auto obfs link");
        let auto_proxy = from_link_config(&auto_link).expect("valid auto obfs proxy");
        assert!(auto_proxy.obfs);
        assert_eq!(auto_proxy.obfs_prefix, ObfsPrefix::Auto);
        assert_eq!(auto_proxy.obfs_prefix.to_mode_for(false), obfs::Mode::Plain);
        assert_eq!(auto_proxy.obfs_prefix.to_mode_for(true), obfs::Mode::Tls);
    }
}

#[doc(hidden)]
pub mod fuzz {
    use std::net::SocketAddr;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    use aes::Aes128;

    use crate::crypto::{
        CAP_BRIEF, CAP_DATAGRAM, CAP_PQ, CAP_STREAM, Psk, VERSION, append_hs_fields_with_path,
        is_handshake_init, new_session_from_dh, parse_counter, parse_hs_fields_with_path,
        peek_session_id,
    };
    use crate::faketcp::Endpoint as FakeTcpEndpoint;
    use crate::faketcp::wire::{
        TCP_HDR_LEN, build_packet, cut as faketcp_cut, parse_packet, parse_segment,
        parse_syn_options, record_len,
    };
    use crate::link::{DATA_HDR, Link, LinkEvent, PROBEREQ_HDR, STREAM_HDR};
    use crate::mimic::clienthello::{
        ECH_PAYLOAD_LENS, ParsedClientHello, build_client_hello, check_server_hello,
        chrome_transport_params, ech_body, parse_client_hello, parse_client_hello_fields,
        parse_ech_body, parse_server_hello,
    };
    use crate::mimic::quic::{
        CryptoAssembler, FRAME_ACK, FRAME_CONNECTION_CLOSE, InitialSecrets, MAX_CRYPTO_STREAM,
        QuicFrame, SHORT_CONN_ID_LEN, ShortHeader, append_crypto_frame, append_varint,
        derive_initial_secrets, handshake_hp, is_early_packet, long_header_cids,
        open_handshake_packet, parse_frames as parse_quic_frames, parse_handshake_header,
        parse_initial_header, read_varint, varint_len,
    };
    use crate::mimic::tls::{SegAcceptor, SegFrom, TLS_SEGMENT, append_record, cut_record};
    use crate::ports::MAX_PORTS;
    use crate::pq::{HYBRID_KEM_KEY_SIZE, KemFrame, PQ_KEM_HDR};
    use crate::stream::tally::{Arrivals, MAX_STRIPES_NAMED, append_tally, read_tally};
    use crate::stream::wire::{
        F_ACK_FREQ, F_DATAGRAM, F_GONE, F_MAX_DATA, F_MEMBER, F_OPEN, F_PING, F_REPAIR, F_RESET,
        F_STREAM, F_TALLY, F_WINDOWS, Frame, Reader as StreamReader, append_ack_freq,
        append_datagram, append_max_data, append_member, append_open, append_repair,
        append_report_part, append_reset, append_stream, append_windows, own_part,
        parse_packet as parse_stream_packet, put_uv, read_uv, uv_len,
    };

    struct FuzzFixtures {
        psk: Psk,
        initial: InitialSecrets,
        hs_hp: Aes128,
        sh_cli: ShortHeader,
        sh_srv: ShortHeader,
        base_ch: ParsedClientHello,
    }

    fn fixtures() -> &'static FuzzFixtures {
        static FIX: OnceLock<FuzzFixtures> = OnceLock::new();
        FIX.get_or_init(|| {
            let psk = Psk::from_raw([0x37; 32]);
            let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
            let initial = derive_initial_secrets(&dcid).expect("derive initial secrets");
            let eph_c = [0x11u8; 32];
            let eph_s = [0x22u8; 32];
            let hs_hp = handshake_hp(&psk, &eph_c, &eph_s).expect("handshake hp");
            let sh_cli = ShortHeader::new(&psk, true);
            let sh_srv = ShortHeader::new(&psk, false);
            let ch_raw = build_client_hello(
                "www.example.com",
                &[0x42u8; HYBRID_KEM_KEY_SIZE],
                &[0x24u8; 32],
                &vec![0x55u8; ECH_PAYLOAD_LENS[0]],
                &chrome_transport_params(),
            )
            .expect("build base ClientHello");
            let (base_ch, _) = parse_client_hello(&ch_raw).expect("parse base ClientHello");
            FuzzFixtures {
                psk,
                initial,
                hs_hp,
                sh_cli,
                sh_srv,
                base_ch,
            }
        })
    }

    fn normalize_quic_frames<'a>(frames: Vec<QuicFrame<'a>>) -> Vec<QuicFrame<'a>> {
        let mut out: Vec<QuicFrame<'a>> = Vec::with_capacity(frames.len());
        for f in frames {
            match (out.last_mut(), f) {
                (Some(QuicFrame::Padding(prev)), QuicFrame::Padding(n)) => {
                    *prev += n;
                }
                (_, other) => out.push(other),
            }
        }
        out
    }

    fn fuzz_quic(data: &[u8], fix: &FuzzFixtures) {
        let _ = is_early_packet(data);
        if let Some((dcid, scid)) = long_header_cids(data) {
            assert!(7 + dcid.len() + scid.len() <= data.len());
        }
        let _ = ShortHeader::is_short_header(data);
        if let Some(dcid) = ShortHeader::peek_dcid(data) {
            assert_eq!(dcid.len(), SHORT_CONN_ID_LEN);
        }
        for (sh, peer) in [(&fix.sh_cli, &fix.sh_srv), (&fix.sh_srv, &fix.sh_cli)] {
            let _ = sh.peek_sid(data);
            if let Some(inner) = sh.unwrap(data) {
                assert!(inner.len() < data.len());
                let rewrapped = peer.wrap(&inner);
                assert_eq!(rewrapped.len(), inner.len() + peer.overhead());
            }
        }

        let mut vcur = data;
        for _ in 0..32 {
            let Some((val, consumed)) = read_varint(vcur) else {
                break;
            };
            assert!((1..=8).contains(&consumed));
            assert!(consumed <= vcur.len());
            assert!(val < (1u64 << 62));

            let mut re = Vec::with_capacity(8);
            append_varint(&mut re, val, 0);
            assert_eq!(re.len(), varint_len(val));
            assert!(re.len() <= consumed);
            assert_eq!(read_varint(&re), Some((val, re.len())));

            let mut re_wide = Vec::with_capacity(consumed);
            append_varint(&mut re_wide, val, consumed);
            assert_eq!(re_wide.len(), consumed);
            assert_eq!(read_varint(&re_wide), Some((val, consumed)));

            vcur = &vcur[consumed..];
        }

        if let Ok(hdr) = parse_initial_header(data) {
            assert!(hdr.dcid.len() <= 20);
            assert!(hdr.scid.len() <= 20);
            assert!(hdr.pn_offset < hdr.end);
            assert!(hdr.end <= data.len());
            assert!(hdr.token.len() < hdr.pn_offset);
            let _ = fix.initial.client.open(&data[..hdr.end], hdr.pn_offset, -1);
        }
        if data.len() >= 16 {
            let raw_off = usize::from(u16::from_be_bytes([data[0], data[1]]));
            let raw_largest = i64::from_be_bytes(data[2..10].try_into().unwrap());
            let _ = fix.initial.client.open(&data[10..], raw_off, raw_largest);
            let _ =
                fix.initial
                    .client
                    .open(&data[10..], usize::MAX - (raw_off & 0x3f), raw_largest);
        }

        if let Ok((dcid, scid, pn_off, end)) = parse_handshake_header(data) {
            assert!(dcid.len() <= 20);
            assert!(scid.len() <= 20);
            assert!(pn_off < end);
            assert!(end <= data.len());
            if let Ok((_pn, payload)) = open_handshake_packet(&fix.hs_hp, &data[..end]) {
                assert!(payload.len() + 4 <= end);
            }
        }
        let _ = open_handshake_packet(&fix.hs_hp, data);

        if let Ok(frames) = parse_quic_frames(data) {
            assert!(frames.len() <= data.len());
            let mut asm = CryptoAssembler::new();
            let mut re = Vec::with_capacity(data.len() + 16);
            for f in &frames {
                match f {
                    QuicFrame::Padding(n) => {
                        assert!(*n > 0 && *n <= data.len());
                        re.resize(re.len() + *n, 0);
                    }
                    QuicFrame::Ping => re.push(0x01),
                    QuicFrame::Ack {
                        largest,
                        delay,
                        first_range,
                        ranges,
                    } => {
                        assert!(ranges.len() <= data.len());
                        re.push(FRAME_ACK as u8);
                        append_varint(&mut re, *largest, 0);
                        append_varint(&mut re, *delay, 0);
                        append_varint(&mut re, ranges.len() as u64, 0);
                        append_varint(&mut re, *first_range, 0);
                        for &(gap, len) in ranges {
                            append_varint(&mut re, gap, 0);
                            append_varint(&mut re, len, 0);
                        }
                    }
                    QuicFrame::Crypto {
                        offset,
                        data: chunk,
                    } => {
                        assert!(chunk.len() <= data.len());
                        let _ = asm.add(*offset, chunk);
                        assert!(asm.contiguous().len() <= MAX_CRYPTO_STREAM);
                        append_crypto_frame(&mut re, *offset, chunk, 0, 0);
                    }
                    QuicFrame::ConnectionClose { error_code, reason } => {
                        assert!(reason.len() <= data.len());
                        re.push(FRAME_CONNECTION_CLOSE as u8);
                        append_varint(&mut re, *error_code, 0);
                        append_varint(&mut re, 0, 0);
                        append_varint(&mut re, reason.len() as u64, 0);
                        re.extend_from_slice(reason);
                    }
                }
            }
            let reparsed = parse_quic_frames(&re).expect("re-encoded QUIC frames must parse");
            assert_eq!(
                normalize_quic_frames(reparsed),
                normalize_quic_frames(frames)
            );
        }
    }

    fn fuzz_tls_and_clienthello(data: &[u8], fix: &FuzzFixtures) {
        if let Some(payload) = parse_ech_body(data) {
            assert!(payload.len() + 10 <= data.len());
            let cfg = data[5];
            let enc_len = usize::from(u16::from_be_bytes([data[6], data[7]]));
            let enc = &data[8..8 + enc_len];
            let re = ech_body(cfg, enc, payload);
            assert_eq!(re.len(), data.len());
            assert_eq!(parse_ech_body(&re), Some(payload));
        }

        if let Ok((ch, consumed)) = parse_client_hello(data) {
            assert!(consumed <= data.len());
            let _ = ch.server_name();
            let _ = ch.key_shares();
            let _ = ch.supported_versions();
            let extracted = ch.extract_mimic_fields();
            assert_eq!(parse_client_hello_fields(data).is_ok(), extracted.is_some());

            let re = ch.marshal();
            assert_eq!(re.len(), consumed);
            assert_eq!(&re[..], &data[..consumed]);
            let (ch2, c2) = parse_client_hello(&re).expect("re-encoded ClientHello must parse");
            assert_eq!(ch2, ch);
            assert_eq!(c2, consumed);
        } else {
            assert!(parse_client_hello_fields(data).is_err());
        }

        if let Ok((sh, consumed)) = parse_server_hello(data) {
            assert!(consumed <= data.len());
            let _ = sh.selected_version();
            let _ = sh.server_key_share();
            let _ = sh.hybrid_share();
            let _ = check_server_hello(&fix.base_ch, &sh);

            let re = sh.marshal();
            assert_eq!(re.len(), consumed);
            assert_eq!(&re[..], &data[..consumed]);
            let (sh2, c2) = parse_server_hello(&re).expect("re-encoded ServerHello must parse");
            assert_eq!(sh2, sh);
            assert_eq!(c2, consumed);
        }

        let mut rcur = data;
        for _ in 0..16 {
            let Some((typ, body, rest)) = cut_record(rcur) else {
                break;
            };
            assert_eq!(5 + body.len() + rest.len(), rcur.len());
            let ver = u16::from_be_bytes([rcur[1], rcur[2]]);
            let mut re = Vec::with_capacity(5 + body.len());
            append_record(&mut re, typ, ver, body);
            let (rtyp, rbody, rrest) = cut_record(&re).expect("re-encoded TLS record must cut");
            assert_eq!(rtyp, typ);
            assert_eq!(rbody, body);
            assert!(rrest.is_empty());
            rcur = rest;
        }

        if data.len() >= 10 {
            let acceptor = SegAcceptor::new(vec![fix.psk.clone()], CAP_PQ | CAP_STREAM);
            let addr: SocketAddr = "198.51.100.1:443".parse().unwrap();
            let split = (usize::from(data[0]) % data.len().max(1)).clamp(1, data.len());
            let raw_at = i64::from_be_bytes(data[1..9].try_into().unwrap()) as isize;
            let _ = acceptor.offer(
                SegFrom {
                    addr,
                    at: 0,
                    most: TLS_SEGMENT,
                },
                &data[..split],
            );
            let _ = acceptor.offer(
                SegFrom {
                    addr,
                    at: raw_at,
                    most: usize::from(data[9]) * 8,
                },
                &data[split..],
            );
        }
    }

    fn fuzz_faketcp(data: &[u8]) {
        let (mss, scale) = parse_syn_options(data);
        assert!(mss >= 1);
        assert!((-1..=14).contains(&scale));

        let rlen = record_len(data);
        let (first, rest) = faketcp_cut(data);
        assert_eq!(first.len() + rest.len(), data.len());
        if rlen > 0 && rlen < data.len() {
            assert_eq!(first.len(), rlen);
        }

        match parse_segment(data) {
            Ok(seg) => {
                assert!(seg.whole_tcp.len() <= data.len());
                assert_eq!(
                    TCP_HDR_LEN + seg.options.len() + seg.payload.len(),
                    seg.whole_tcp.len()
                );
                let (smss, sscale) = parse_syn_options(seg.options);
                assert!(smss >= 1 && (-1..=14).contains(&sscale));
                assert_eq!(parse_packet(data).is_ok(), seg.is_sound());

                if let Some(re) = build_packet(&seg) {
                    let reparsed =
                        parse_packet(&re).expect("rebuilt faketcp packet must pass checksum");
                    assert_eq!(reparsed.src_ip, seg.src_ip);
                    assert_eq!(reparsed.dst_ip, seg.dst_ip);
                    assert_eq!(reparsed.src_port, seg.src_port);
                    assert_eq!(reparsed.dst_port, seg.dst_port);
                    assert_eq!(reparsed.seq, seg.seq);
                    assert_eq!(reparsed.ack, seg.ack);
                    assert_eq!(reparsed.flags, seg.flags);
                    assert_eq!(reparsed.window, seg.window);
                    assert_eq!(reparsed.ttl, seg.ttl);
                    assert_eq!(reparsed.options, seg.options);
                    assert_eq!(reparsed.payload, seg.payload);
                }

                let ep = FakeTcpEndpoint::new_client(
                    seg.dst_ip,
                    seg.dst_port,
                    seg.src_ip,
                    seg.src_port,
                    seg.ack,
                );
                let _ = ep.on_packet(data);
            }
            Err(_) => {
                assert!(parse_packet(data).is_err());
            }
        }
    }

    fn fuzz_stream(data: &[u8]) {
        let mut ucur = data;
        for _ in 0..32 {
            let Some((val, consumed)) = read_uv(ucur) else {
                break;
            };
            assert!((1..=10).contains(&consumed));
            assert!(consumed <= ucur.len());
            let mut re = Vec::with_capacity(10);
            put_uv(&mut re, val);
            assert_eq!(re.len(), uv_len(val));
            assert!(re.len() <= consumed);
            assert_eq!(read_uv(&re), Some((val, re.len())));
            ucur = &ucur[consumed..];
        }

        let own = own_part(data);
        assert!(own.len() <= data.len());

        let mut tr = StreamReader::new(data);
        if let Some(tally) = read_tally(&mut tr) {
            let consumed = data.len() - tr.b.len();
            assert!(consumed <= data.len());
            assert!(tally.stripes.len() <= MAX_STRIPES_NAMED);

            let mut re = Vec::new();
            append_tally(&mut re, &tally);
            let mut rr = StreamReader::new(&re[1..]);
            let reparsed = read_tally(&mut rr).expect("re-encoded Tally must decode");
            assert_eq!(reparsed, tally);
            assert!(rr.b.is_empty());
        }

        if let Ok(parsed) = parse_stream_packet(data) {
            let mut reports = Vec::new();
            let mut body_frames: Vec<&Frame<'_>> = Vec::new();
            let mut payload_sum = 0usize;
            for f in &parsed.frames {
                payload_sum += f.data.len() + f.addr.len();
                match f.typ {
                    F_TALLY => append_tally(&mut reports, f.tally.as_ref().unwrap()),
                    F_GONE => reports.push(F_GONE),
                    _ => body_frames.push(f),
                }
            }
            assert!(payload_sum <= data.len());

            let mut re = Vec::with_capacity(data.len() + 16);
            if parsed.pn == 0 && reports.is_empty() {
                re.extend_from_slice(&[0x00, 0x00]);
            } else {
                append_report_part(&mut re, &reports);
            }
            if parsed.pn != 0 {
                put_uv(&mut re, parsed.pn);
                put_uv(&mut re, parsed.below);
                for f in body_frames {
                    match f.typ {
                        F_STREAM => append_stream(&mut re, f.id, f.off, f.data, f.fin),
                        F_MAX_DATA => append_max_data(&mut re, f.id, f.max),
                        F_WINDOWS => append_windows(&mut re, f.id, f.max),
                        F_RESET => append_reset(&mut re, f.id, f.code),
                        F_OPEN => append_open(&mut re, f.id, f.addr),
                        F_PING => re.push(F_PING),
                        F_ACK_FREQ => append_ack_freq(&mut re, f.id, f.max, f.off),
                        F_DATAGRAM => append_datagram(&mut re, f.id, f.data),
                        F_MEMBER => append_member(&mut re, f.id as usize, f.off),
                        F_REPAIR => {
                            append_repair(&mut re, f.off, f.max, f.id as usize, f.seed, f.data)
                        }
                        other => unreachable!("unexpected stream frame {other:#x}"),
                    }
                }
            }
            let reparsed = parse_stream_packet(&re).expect("re-encoded stream packet must parse");
            assert_eq!(reparsed.pn, parsed.pn);
            assert_eq!(reparsed.below, parsed.below);
            assert_eq!(reparsed.frames, parsed.frames);
        }

        if data.len() >= 16 {
            let mut arr = Arrivals::new();
            let t0 = Instant::now();
            for (idx, chunk) in data.chunks_exact(8).take(8).enumerate() {
                let pn = u64::from_be_bytes(chunk.try_into().unwrap()).max(1);
                arr.add(pn, t0 + Duration::from_millis(idx as u64), true);
            }
            let _ = arr.settle(t0 + Duration::from_millis(50));
            let _ = arr.settle_due();
        }
    }

    fn fuzz_crypto_pq_and_link(data: &[u8], fix: &FuzzFixtures) {
        let _ = is_handshake_init(data);
        let _ = peek_session_id(data);
        if let Some(first8) = data.first_chunk::<8>() {
            let ctr = u64::from_be_bytes(*first8);
            let (_up, path, num) = parse_counter(ctr);
            assert!(path <= 0x7f);
            assert!(num < (1u64 << 56));
        }

        if let Some((versions, caps, path_join)) = parse_hs_fields_with_path(data) {
            assert!(versions.len() <= data.len());
            if versions.len() <= u8::MAX as usize {
                let mut re = Vec::with_capacity(24 + versions.len());
                append_hs_fields_with_path(&mut re, &versions, caps, path_join);
                let reparsed =
                    parse_hs_fields_with_path(&re).expect("re-encoded hs fields must parse");
                assert_eq!(reparsed, (versions, caps, path_join));
            }
        }

        if let Some(kf) = KemFrame::decode(data) {
            assert!(PQ_KEM_HDR + kf.data.len() <= data.len());
            let re = kf.encode();
            assert_eq!(KemFrame::decode(&re).as_ref(), Some(&kf));
            let exact = kf
                .encode_padded(0)
                .expect("decoded KemFrame must encode_padded");
            assert_eq!(exact.len(), PQ_KEM_HDR + kf.data.len());
            assert_eq!(&exact[1..], &data[1..exact.len()]);
            assert_eq!(KemFrame::decode(&exact), Some(kf));
        }

        let dh = [0x91u8; 32];
        let eph_c = [0x12u8; 32];
        let eph_s = [0x34u8; 32];
        let now = Instant::now();

        for caps in [
            CAP_STREAM | CAP_DATAGRAM | CAP_BRIEF,
            CAP_PQ | CAP_STREAM | CAP_DATAGRAM,
        ] {
            let cli_sess = Arc::new(
                new_session_from_dh(
                    &fix.psk,
                    &dh,
                    &eph_c,
                    &eph_s,
                    0x1020_3040,
                    true,
                    VERSION,
                    caps,
                    caps,
                )
                .expect("test client session"),
            );
            let srv_sess = Arc::new(
                new_session_from_dh(
                    &fix.psk,
                    &dh,
                    &eph_c,
                    &eph_s,
                    0x1020_3040,
                    false,
                    VERSION,
                    caps,
                    caps,
                )
                .expect("test server session"),
            );
            let srv_link = Link::new(srv_sess, None);
            let _ = srv_link.open_packet(&mut data.to_vec(), &mut Vec::new(), now);

            if (caps & CAP_PQ) == 0 {
                let _ = srv_link.seal_keepalive_on(0, false, now);
                let _ = srv_link.seal_keepalive_on(0, false, now);
            }

            let path = data.first().map(|b| b & 0x07).unwrap_or(0);
            let (_ctr, mut sealed) = cli_sess.seal(path, data).expect("seal fuzzed inner frame");
            if let Ok(outcome) = srv_link.open_unwrapped(&mut sealed, 0, now) {
                match outcome.event {
                    LinkEvent::Stream { data: payload, .. } => {
                        assert!(STREAM_HDR + payload.len() <= data.len());
                    }
                    LinkEvent::Data { data: payload, .. } => {
                        assert!(DATA_HDR + payload.len() <= data.len());
                    }
                    LinkEvent::ProbeReq { specs, .. } => {
                        assert!(PROBEREQ_HDR + specs.len() * 3 <= data.len());
                    }
                    LinkEvent::Kem(kf) => {
                        assert!(PQ_KEM_HDR + kf.data.len() <= data.len());
                    }
                    LinkEvent::Keepalive | LinkEvent::Probe { .. } | LinkEvent::None => {}
                }
                if let Some(ports) = outcome.declared_ports {
                    assert!(ports.len() <= MAX_PORTS);
                }
            }
        }
    }

    pub fn fuzz_wire(data: &[u8]) {
        let fix = fixtures();
        fuzz_quic(data, fix);
        fuzz_tls_and_clienthello(data, fix);
        fuzz_faketcp(data);
        fuzz_stream(data);
        fuzz_crypto_pq_and_link(data, fix);
    }
}
