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
