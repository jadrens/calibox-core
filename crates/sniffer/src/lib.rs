#![doc = include_str!("../README.md")]

mod config;
mod detect;
mod http;
mod protocol;
mod quic;
mod tls;

pub use config::{Config, DomainPattern, PortRange, ProtocolConfig, SniffProtocols};
pub use protocol::{Protocol, ProtocolSet};

use anyhow::Result;
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: Protocol,
    /// `None` if only the protocol is known.
    pub domain: Option<String>,
    pub override_destination: bool,
}

impl SniffResult {
    fn only(protocol: Protocol) -> Self {
        Self {
            protocol,
            domain: None,
            override_destination: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SniffStatus {
    Matched(SniffResult),
    NeedMore,
    NotMatched,
}

#[derive(Clone, Debug)]
struct CompiledProtocol {
    ports: Vec<PortRange>,
    override_destination: bool,
}

impl CompiledProtocol {
    fn matches_port(&self, port: u16) -> bool {
        self.ports.iter().any(|range| range.contains(port))
    }
}

/// How long to wait for the client on a port where the server usually speaks first.
const SERVER_FIRST_WAIT: Duration = Duration::from_millis(10);

/// FTP, Telnet, SMTP, POP3, NNTP, IMAP, MySQL and VNC. SSH is not listed because its clients
/// send their banner without waiting for the server.
pub fn server_speaks_first(port: u16) -> bool {
    matches!(
        port,
        21 | 23 | 25 | 110 | 119 | 143 | 587 | 2525 | 3306 | 5900..=5909
    )
}

/// Compiled protocol sniffer shared across engine sessions.
#[derive(Clone, Debug)]
pub struct Sniffer {
    enable: bool,
    parse_pure_ip: bool,
    force_dns_mapping: bool,
    timeout: Duration,
    http: Option<CompiledProtocol>,
    tls: Option<CompiledProtocol>,
    quic: Option<CompiledProtocol>,
    force_domain: Vec<DomainPattern>,
    skip_domain: Vec<DomainPattern>,
    skip_src: Vec<IpNet>,
    skip_dst: Vec<IpNet>,
}

impl Sniffer {
    pub fn new(config: Config) -> Result<Self> {
        config.validate()?;
        let default_override = config.override_destination;
        let protocols = config.sniff.unwrap_or_else(SniffProtocols::default_enabled);

        let compile = |cfg: Option<ProtocolConfig>| -> Option<CompiledProtocol> {
            let cfg = cfg?;
            if cfg.ports.is_empty() {
                return None;
            }
            Some(CompiledProtocol {
                ports: cfg.ports,
                override_destination: cfg.override_destination.unwrap_or(default_override),
            })
        };

        let force_domain = config
            .force_domain
            .iter()
            .map(|p| DomainPattern::parse(p))
            .collect::<Result<Vec<_>>>()?;
        let skip_domain = config
            .skip_domain
            .iter()
            .map(|p| DomainPattern::parse(p))
            .collect::<Result<Vec<_>>>()?;
        let skip_src = config
            .skip_src_address
            .iter()
            .map(|s| config::parse_cidr_or_ip(s))
            .collect::<Result<Vec<_>>>()?;
        let skip_dst = config
            .skip_dst_address
            .iter()
            .map(|s| config::parse_cidr_or_ip(s))
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            enable: config.enable,
            parse_pure_ip: config.parse_pure_ip,
            force_dns_mapping: config.force_dns_mapping,
            timeout: Duration::from_millis(config.timeout),
            http: compile(protocols.http),
            tls: compile(protocols.tls),
            quic: compile(protocols.quic),
            force_domain,
            skip_domain,
            skip_src,
            skip_dst,
        })
    }

    pub fn enabled_by_default(&self) -> bool {
        self.enable
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// How long to wait for the first data. The rest has [`Self::timeout`] in total.
    pub fn first_wait(&self, plan: &TcpPlan) -> Duration {
        if plan.server_first {
            self.timeout.min(SERVER_FIRST_WAIT)
        } else {
            self.timeout
        }
    }

    fn should_inspect(
        &self,
        source: SocketAddr,
        original_ip: Option<IpAddr>,
        host: &str,
        is_fake_ip: bool,
    ) -> bool {
        if self.is_skipped_address(source, original_ip) {
            return false;
        }

        let is_pure_ip = host.parse::<IpAddr>().is_ok();
        if !is_pure_ip && self.skip_domain.iter().any(|p| p.matches(host)) {
            return false;
        }
        if !is_pure_ip && self.force_domain.iter().any(|p| p.matches(host)) {
            return true;
        }
        if is_fake_ip {
            self.force_dns_mapping
        } else if is_pure_ip {
            self.parse_pure_ip
        } else {
            false
        }
    }

    fn is_skipped_domain(&self, domain: &str) -> bool {
        self.skip_domain.iter().any(|p| p.matches(domain))
    }

    /// Determine which TCP protocols (TLS / HTTP) should inspect this flow, if any.
    pub fn tcp_plan(
        &self,
        source: SocketAddr,
        original_ip: Option<IpAddr>,
        host: &str,
        port: u16,
        is_fake_ip: bool,
    ) -> Option<TcpPlan> {
        let tls_override = self
            .tls
            .as_ref()
            .filter(|p| p.matches_port(port))
            .map(|p| p.override_destination);
        let http_override = self
            .http
            .as_ref()
            .filter(|p| p.matches_port(port))
            .map(|p| p.override_destination);
        if tls_override.is_none() && http_override.is_none() {
            return None;
        }
        if !self.should_inspect(source, original_ip, host, is_fake_ip) {
            return None;
        }
        Some(TcpPlan {
            tls_override,
            http_override,
            wanted: ProtocolSet::NONE,
            server_first: server_speaks_first(port),
        })
    }

    /// Determine whether QUIC sniffing should inspect this UDP flow.
    pub fn udp_plan(
        &self,
        source: SocketAddr,
        original_ip: Option<IpAddr>,
        host: &str,
        port: u16,
        is_fake_ip: bool,
    ) -> Option<UdpPlan> {
        let quic_override = self
            .quic
            .as_ref()
            .filter(|p| p.matches_port(port))
            .map(|p| p.override_destination)?;
        if !self.should_inspect(source, original_ip, host, is_fake_ip) {
            return None;
        }
        Some(UdpPlan {
            quic_override: Some(quic_override),
            wanted: ProtocolSet::NONE,
        })
    }

    pub fn sniff_tcp(&self, plan: TcpPlan, buf: &[u8]) -> SniffStatus {
        let mut need_more = false;
        if let Some(override_destination) = plan.tls_override {
            match tls::parse_tls_record(buf) {
                tls::TlsParse::Domain(domain) => {
                    return self.found(Protocol::Tls, domain, override_destination, plan.wanted);
                }
                tls::TlsParse::NeedMore => need_more = true,
                tls::TlsParse::NotMatched => {}
            }
        }
        if let Some(override_destination) = plan.http_override {
            match http::parse_http(buf) {
                http::HttpParse::Domain(domain) => {
                    return self.found(Protocol::Http, domain, override_destination, plan.wanted);
                }
                http::HttpParse::NeedMore => need_more = true,
                http::HttpParse::NotMatched => {}
            }
        }
        if need_more {
            return SniffStatus::NeedMore;
        }
        match detect::tcp(buf, plan.wanted) {
            detect::Detected::Yes(protocol) => SniffStatus::Matched(SniffResult::only(protocol)),
            detect::Detected::NeedMore => SniffStatus::NeedMore,
            detect::Detected::No => SniffStatus::NotMatched,
        }
    }

    /// The result if no more data arrives.
    pub fn finish_tcp(&self, plan: TcpPlan, buf: &[u8]) -> Option<SniffResult> {
        match detect::tcp(buf, plan.wanted) {
            detect::Detected::Yes(protocol) => Some(SniffResult::only(protocol)),
            _ => None,
        }
    }

    fn found(
        &self,
        protocol: Protocol,
        domain: String,
        override_destination: bool,
        wanted: ProtocolSet,
    ) -> SniffStatus {
        if !self.is_skipped_domain(&domain) {
            SniffStatus::Matched(SniffResult {
                protocol,
                domain: Some(domain),
                override_destination,
            })
        } else if wanted.contains(protocol) {
            SniffStatus::Matched(SniffResult::only(protocol))
        } else {
            SniffStatus::NotMatched
        }
    }

    /// Whether the source or the destination is excluded from sniffing.
    fn is_skipped_address(&self, source: SocketAddr, original_ip: Option<IpAddr>) -> bool {
        let source = source.ip().to_canonical();
        let target = original_ip.map(|ip| ip.to_canonical());
        self.skip_src.iter().any(|net| net.contains(&source))
            || target.is_some_and(|ip| self.skip_dst.iter().any(|net| net.contains(&ip)))
    }

    /// Extends a plan to detect the `wanted` protocols on any port, for `PROTOCOL` rules.
    pub fn detect_tcp(
        &self,
        plan: Option<TcpPlan>,
        source: SocketAddr,
        original_ip: Option<IpAddr>,
        port: u16,
        wanted: ProtocolSet,
    ) -> Option<TcpPlan> {
        let wanted = wanted & ProtocolSet::TCP;
        if wanted.is_empty() || self.is_skipped_address(source, original_ip) {
            return plan;
        }
        Some(TcpPlan {
            wanted,
            server_first: server_speaks_first(port),
            ..plan.unwrap_or_default()
        })
    }

    /// See [`Self::detect_tcp`].
    pub fn detect_udp(
        &self,
        plan: Option<UdpPlan>,
        source: SocketAddr,
        original_ip: Option<IpAddr>,
        wanted: ProtocolSet,
    ) -> Option<UdpPlan> {
        let wanted = wanted & ProtocolSet::UDP;
        if wanted.is_empty() || self.is_skipped_address(source, original_ip) {
            return plan;
        }
        Some(UdpPlan {
            wanted,
            ..plan.unwrap_or_default()
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpPlan {
    wanted: ProtocolSet,
    server_first: bool,
    tls_override: Option<bool>,
    http_override: Option<bool>,
}

impl TcpPlan {
    /// `None` if no domain is read, otherwise whether it can replace the destination.
    pub fn domain(&self) -> Option<bool> {
        self.tls_override
            .into_iter()
            .chain(self.http_override)
            .reduce(|a, b| a || b)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpPlan {
    wanted: ProtocolSet,
    quic_override: Option<bool>,
}

impl UdpPlan {
    /// See [`TcpPlan::domain`].
    pub fn domain(&self) -> Option<bool> {
        self.quic_override
    }
}

/// Stateful QUIC Initial sniffer that reassembles multi-packet ClientHello CRYPTO frames
/// (for example, post-quantum hybrid key shares split across multiple Initial packets).
pub struct QuicSniffer {
    plan: UdpPlan,
    reassembler: quic::QuicReassembler,
    /// The protocol of the first packet.
    detected: Option<Protocol>,
    started: bool,
}

impl QuicSniffer {
    pub fn new(plan: UdpPlan) -> Self {
        Self {
            plan,
            reassembler: quic::QuicReassembler::new(),
            detected: None,
            started: false,
        }
    }

    /// Looks for everything, whatever is configured.
    pub fn for_capture() -> Self {
        Self::new(UdpPlan {
            wanted: ProtocolSet::UDP,
            quic_override: Some(false),
        })
    }

    pub fn feed(&mut self, sniffer: &Sniffer, packet: &[u8]) -> SniffStatus {
        if !std::mem::replace(&mut self.started, true) {
            self.detected = detect::udp(packet, self.plan.wanted);
        }
        let status = match self.plan.quic_override {
            Some(override_destination) => match self.reassembler.feed(packet) {
                tls::TlsParse::Domain(domain) => sniffer.found(
                    Protocol::Quic,
                    domain,
                    override_destination,
                    self.plan.wanted,
                ),
                tls::TlsParse::NeedMore => SniffStatus::NeedMore,
                tls::TlsParse::NotMatched => SniffStatus::NotMatched,
            },
            None => SniffStatus::NotMatched,
        };
        match (status, self.finish()) {
            (SniffStatus::NotMatched, Some(result)) => SniffStatus::Matched(result),
            (status, _) => status,
        }
    }

    /// The result if no more packets arrive.
    pub fn finish(&self) -> Option<SniffResult> {
        self.detected.map(SniffResult::only)
    }
}

/// The protocol of a TCP connection that starts with `data`.
pub fn tcp_protocol(data: &[u8]) -> Option<Protocol> {
    match detect::tcp(data, ProtocolSet::TCP) {
        detect::Detected::Yes(protocol) => Some(protocol),
        _ => None,
    }
}

/// Validate and normalize a sniffed hostname. Rejects IP literals, empty labels, and invalid ASCII.
pub(crate) fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    // Must contain only valid DNS hostname bytes (ASCII letters, digits, '-', '.', '_').
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::Aes128;
    use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
    use aes_gcm::{AeadInPlace, Aes128Gcm, Nonce};
    use hkdf::Hkdf;
    use sha2::Sha256;

    fn build_client_hello_handshake(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let name_bytes = name.as_bytes();
            let list_len = (3 + name_bytes.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00); // host_name
            exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(name_bytes);
        }
        // Dummy supported_versions extension
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(&0x0304u16.to_be_bytes());

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods_len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_record(payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + payload.len());
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    fn build_quic_initial(
        version: u32,
        dcid: &[u8],
        pn: u32,
        crypto_frames: &[(u64, &[u8])],
    ) -> Vec<u8> {
        let (pkt_type, salt, key_label, iv_label, hp_label) = match version {
            0x0000_0001 => (
                0x00u8,
                &[
                    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4,
                    0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
                ],
                b"quic key" as &[u8],
                b"quic iv" as &[u8],
                b"quic hp" as &[u8],
            ),
            0x6b33_43cf => (
                0x01u8,
                &[
                    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e,
                    0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
                ],
                b"quicv2 key" as &[u8],
                b"quicv2 iv" as &[u8],
                b"quicv2 hp" as &[u8],
            ),
            _ => unreachable!(),
        };

        fn push_varint(out: &mut Vec<u8>, v: u64) {
            if v < 64 {
                out.push(v as u8);
            } else if v < 16384 {
                out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
            } else {
                out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
            }
        }

        let mut plaintext = Vec::new();
        for &(offset, data) in crypto_frames {
            plaintext.push(0x06); // CRYPTO
            push_varint(&mut plaintext, offset);
            push_varint(&mut plaintext, data.len() as u64);
            plaintext.extend_from_slice(data);
        }
        // Pad to ensure sample (pn_offset + 4..pn_offset + 20) fits comfortably.
        if plaintext.len() < 32 {
            plaintext.resize(32, 0x00);
        }

        let pn_bytes = pn.to_be_bytes(); // 4-byte packet number
        let payload_len = (pn_bytes.len() + plaintext.len() + 16) as u64;

        let mut header = Vec::new();
        header.push(0xc0 | (pkt_type << 4) | 0x03); // Long header + fixed bit + type + 4-byte PN
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // scid_len
        header.push(0); // token_len
        push_varint(&mut header, payload_len);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let expand = |hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]| {
            let mut info = Vec::new();
            info.extend_from_slice(&(out.len() as u16).to_be_bytes());
            info.push((6 + label.len()) as u8);
            info.extend_from_slice(b"tls13 ");
            info.extend_from_slice(label);
            info.push(0);
            hkdf.expand(&info, out).unwrap();
        };

        let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
        let mut client_secret = [0u8; 32];
        expand(&initial_hkdf, b"client in", &mut client_secret);
        let client_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).unwrap();
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp_key = [0u8; 16];
        expand(&client_hkdf, key_label, &mut key);
        expand(&client_hkdf, iv_label, &mut iv);
        expand(&client_hkdf, hp_label, &mut hp_key);

        let mut nonce = iv;
        let pn_u64 = (pn as u64).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_u64[i];
        }

        let aead = Aes128Gcm::new_from_slice(&key).unwrap();
        let tag = aead
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut plaintext)
            .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&plaintext);
        packet.extend_from_slice(&tag);

        // Apply header protection.
        let sample = &packet[pn_offset + 4..pn_offset + 20];
        let hp = Aes128::new_from_slice(&hp_key).unwrap();
        let mut mask = GenericArray::clone_from_slice(sample);
        hp.encrypt_block(&mut mask);
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn tls_sni_single_and_fragmented() {
        let sniffer = Sniffer::new(Config {
            enable: true,
            ..Default::default()
        })
        .unwrap();
        let src: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let plan = sniffer
            .tcp_plan(
                src,
                Some("93.184.216.34".parse().unwrap()),
                "93.184.216.34",
                443,
                false,
            )
            .unwrap();

        let hs = build_client_hello_handshake(Some("API.Example.ORG."));
        let rec = wrap_tls_record(&hs);

        // Partial prefix -> NeedMore
        assert_eq!(sniffer.sniff_tcp(plan, &rec[..3]), SniffStatus::NeedMore);
        assert_eq!(sniffer.sniff_tcp(plan, &rec[..10]), SniffStatus::NeedMore);

        // Full record -> Matched
        assert_eq!(
            sniffer.sniff_tcp(plan, &rec),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Tls,
                domain: Some("api.example.org".into()),
                override_destination: true,
            })
        );

        // Fragmented across two TLS handshake records
        let split = hs.len() / 2;
        let mut frag = wrap_tls_record(&hs[..split]);
        assert_eq!(sniffer.sniff_tcp(plan, &frag), SniffStatus::NeedMore);
        frag.extend_from_slice(&wrap_tls_record(&hs[split..]));
        assert_eq!(
            sniffer.sniff_tcp(plan, &frag),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Tls,
                domain: Some("api.example.org".into()),
                override_destination: true,
            })
        );
    }

    #[test]
    fn http_host_and_rejects_ip_literal() {
        let sniffer = Sniffer::new(Config {
            enable: true,
            ..Default::default()
        })
        .unwrap();
        let src: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        let plan = sniffer
            .tcp_plan(
                src,
                Some("93.184.216.34".parse().unwrap()),
                "93.184.216.34",
                80,
                false,
            )
            .unwrap();

        assert_eq!(sniffer.sniff_tcp(plan, b"GE"), SniffStatus::NeedMore);
        for line in [
            "GET / HTTP/1.invalid",
            "GET / HTTP/2",
            "GET / HTTP/1.1 extra",
        ] {
            let request = format!("{line}\r\nHost: example.test\r\n\r\n");
            assert_eq!(
                sniffer.sniff_tcp(plan, request.as_bytes()),
                SniffStatus::NotMatched
            );
        }
        assert_eq!(
            sniffer.sniff_tcp(plan, b"GET / HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n"),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Http,
                domain: Some("example.com".into()),
                override_destination: true,
            })
        );
        // IP literal Host must not be treated as a sniffed domain.
        assert_eq!(
            sniffer.sniff_tcp(plan, b"GET / HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n"),
            SniffStatus::NotMatched
        );
        // Non-HTTP banner -> NotMatched immediately.
        assert_eq!(
            sniffer.sniff_tcp(plan, b"SSH-2.0-OpenSSH_9.9\r\n"),
            SniffStatus::NotMatched
        );
    }

    #[test]
    fn quic_v1_and_v2_initial_sni_with_split_crypto() {
        let sniffer = Sniffer::new(Config {
            enable: true,
            ..Default::default()
        })
        .unwrap();
        let src: SocketAddr = "127.0.0.1:3333".parse().unwrap();
        let plan = sniffer
            .udp_plan(src, Some("1.1.1.1".parse().unwrap()), "1.1.1.1", 443, false)
            .unwrap();

        let hs = build_client_hello_handshake(Some("quic.example.net"));
        let mid = hs.len() / 2;

        // QUIC v1 with out-of-order CRYPTO frames
        let pkt_v1 = build_quic_initial(
            0x0000_0001,
            b"\x83\x94\xc8\xf0\x3e\x51\x57\x08",
            2,
            &[(mid as u64, &hs[mid..]), (0, &hs[..mid])],
        );
        assert_eq!(
            QuicSniffer::new(plan).feed(&sniffer, &pkt_v1),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Quic,
                domain: Some("quic.example.net".into()),
                override_destination: true,
            })
        );

        // QUIC v2
        let pkt_v2 = build_quic_initial(
            0x6b33_43cf,
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
            7,
            &[(0, &hs)],
        );
        assert_eq!(
            QuicSniffer::new(plan).feed(&sniffer, &pkt_v2),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Quic,
                domain: Some("quic.example.net".into()),
                override_destination: true,
            })
        );
    }

    #[test]
    fn domain_and_ip_filters_and_override_precedence() {
        let sniffer = Sniffer::new(Config {
            enable: true,
            parse_pure_ip: true,
            force_dns_mapping: false,
            override_destination: false,
            sniff: Some(SniffProtocols {
                tls: Some(ProtocolConfig {
                    ports: vec![PortRange::single(443)],
                    override_destination: Some(true),
                }),
                http: Some(ProtocolConfig {
                    ports: vec![PortRange::single(80)],
                    override_destination: None,
                }),
                quic: None,
            }),
            force_domain: vec!["+.force.test".into()],
            skip_domain: vec!["*.skip.test".into(), "blocked.local".into()],
            skip_src_address: vec!["10.0.0.0/8".into()],
            skip_dst_address: vec!["192.168.1.10".into()],
            ..Default::default()
        })
        .unwrap();

        let ok_src: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let skipped_src: SocketAddr = "10.1.2.3:5000".parse().unwrap();

        // Skipped source IP (including IPv4-mapped IPv6 on dual-stack listeners)
        assert!(
            sniffer
                .tcp_plan(
                    skipped_src,
                    Some("1.1.1.1".parse().unwrap()),
                    "1.1.1.1",
                    443,
                    false
                )
                .is_none()
        );
        assert!(
            sniffer
                .tcp_plan(
                    "[::ffff:10.1.2.3]:5000".parse().unwrap(),
                    Some("1.1.1.1".parse().unwrap()),
                    "1.1.1.1",
                    443,
                    false
                )
                .is_none()
        );
        // Skipped dst IP (including IPv4-mapped IPv6)
        assert!(
            sniffer
                .tcp_plan(
                    ok_src,
                    Some("192.168.1.10".parse().unwrap()),
                    "192.168.1.10",
                    443,
                    false
                )
                .is_none()
        );
        assert!(
            sniffer
                .tcp_plan(
                    ok_src,
                    Some("::ffff:192.168.1.10".parse().unwrap()),
                    "192.168.1.10",
                    443,
                    false
                )
                .is_none()
        );
        // force-dns-mapping=false skips Fake-IP restored domains unless in force-domain
        assert!(
            sniffer
                .tcp_plan(
                    ok_src,
                    Some("198.18.0.2".parse().unwrap()),
                    "normal.test",
                    443,
                    true
                )
                .is_none()
        );
        assert!(
            sniffer
                .tcp_plan(
                    ok_src,
                    Some("198.18.0.2".parse().unwrap()),
                    "a.force.test",
                    443,
                    true
                )
                .is_some()
        );
        // skip-domain rejects matching sniffed SNI
        let plan = sniffer
            .tcp_plan(
                ok_src,
                Some("1.1.1.1".parse().unwrap()),
                "1.1.1.1",
                443,
                false,
            )
            .unwrap();
        let skipped_hello = wrap_tls_record(&build_client_hello_handshake(Some("a.skip.test")));
        assert_eq!(
            sniffer.sniff_tcp(plan, &skipped_hello),
            SniffStatus::NotMatched
        );

        // Per-protocol override-destination takes precedence over global false
        let ok_hello = wrap_tls_record(&build_client_hello_handshake(Some("ok.example")));
        assert_eq!(
            sniffer.sniff_tcp(plan, &ok_hello),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Tls,
                domain: Some("ok.example".into()),
                override_destination: true,
            })
        );
        // HTTP inherits global override_destination=false
        let http_plan = sniffer
            .tcp_plan(
                ok_src,
                Some("1.1.1.1".parse().unwrap()),
                "1.1.1.1",
                80,
                false,
            )
            .unwrap();
        assert_eq!(
            sniffer.sniff_tcp(http_plan, b"GET / HTTP/1.1\r\nHost: ok.example\r\n\r\n"),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Http,
                domain: Some("ok.example".into()),
                override_destination: false,
            })
        );
    }

    #[test]
    fn fake_ip_uses_force_dns_mapping_even_when_host_is_ip_literal() {
        let src: SocketAddr = "127.0.0.1:6000".parse().unwrap();
        let fake_ip: IpAddr = "198.18.0.5".parse().unwrap();

        let sniffer_force = Sniffer::new(Config {
            enable: true,
            parse_pure_ip: false,
            force_dns_mapping: true,
            ..Default::default()
        })
        .unwrap();
        assert!(
            sniffer_force
                .tcp_plan(src, Some(fake_ip), "198.18.0.5", 443, true)
                .is_some()
        );
        assert!(
            sniffer_force
                .tcp_plan(src, Some("1.1.1.1".parse().unwrap()), "1.1.1.1", 443, false)
                .is_none()
        );

        let sniffer_no_force = Sniffer::new(Config {
            enable: true,
            parse_pure_ip: true,
            force_dns_mapping: false,
            ..Default::default()
        })
        .unwrap();
        assert!(
            sniffer_no_force
                .tcp_plan(src, Some(fake_ip), "198.18.0.5", 443, true)
                .is_none()
        );
    }

    #[test]
    fn quic_sniffer_reassembles_two_packet_post_quantum_client_hello() {
        let sniffer = Sniffer::new(Config {
            enable: true,
            ..Default::default()
        })
        .unwrap();
        let src: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let plan = sniffer
            .udp_plan(src, Some("1.1.1.1".parse().unwrap()), "1.1.1.1", 443, false)
            .unwrap();

        // Build a post-quantum-sized ClientHello where a large key_share (0x0033) precedes SNI.
        let mut exts = Vec::new();
        let key_share_payload = vec![0xab; 1200];
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&(key_share_payload.len() as u16).to_be_bytes());
        exts.extend_from_slice(&key_share_payload);

        let name = b"pq.example.org";
        let list_len = (3 + name.len()) as u16;
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x55; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let split = 1000;
        let dcid = b"\x11\x22\x33\x44\x55\x66\x77\x88";
        let pkt1 = build_quic_initial(0x0000_0001, dcid, 0, &[(0, &hs[..split])]);
        let pkt2 = build_quic_initial(0x0000_0001, dcid, 1, &[(split as u64, &hs[split..])]);

        // In-order delivery
        let mut qs = QuicSniffer::new(plan);
        assert_eq!(qs.feed(&sniffer, &pkt1), SniffStatus::NeedMore);
        assert_eq!(
            qs.feed(&sniffer, &pkt2),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Quic,
                domain: Some("pq.example.org".into()),
                override_destination: true,
            })
        );

        // Out-of-order delivery
        let mut qs_ooo = QuicSniffer::new(plan);
        assert_eq!(qs_ooo.feed(&sniffer, &pkt2), SniffStatus::NeedMore);
        assert_eq!(
            qs_ooo.feed(&sniffer, &pkt1),
            SniffStatus::Matched(SniffResult {
                protocol: Protocol::Quic,
                domain: Some("pq.example.org".into()),
                override_destination: true,
            })
        );
    }

    #[test]
    fn detection_covers_other_ports_and_keeps_domains() {
        let config = Config {
            enable: true,
            skip_src_address: vec!["10.0.0.9".into()],
            ..Config::default()
        };
        let sniffer = Sniffer::new(config).unwrap();
        let ip = Some("192.0.2.1".parse().unwrap());
        let plan = |source: &str, port| {
            let source = source.parse().unwrap();
            let plan = sniffer.tcp_plan(source, ip, "192.0.2.1", port, false);
            sniffer.detect_tcp(plan, source, ip, port, ProtocolSet::ALL)
        };
        assert_eq!(plan("10.0.0.9:1", 22), None);
        let ssh = plan("10.0.0.1:1", 22).unwrap();
        assert_eq!(sniffer.sniff_tcp(ssh, b"SS"), SniffStatus::NeedMore);
        assert_eq!(sniffer.finish_tcp(ssh, b"SS"), None);
        let only = |protocol| SniffStatus::Matched(SniffResult::only(protocol));
        assert_eq!(sniffer.sniff_tcp(ssh, b"SSH-2.0-x"), only(Protocol::Ssh));
        let request = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        assert_eq!(sniffer.sniff_tcp(ssh, request), only(Protocol::Http));
        // On a sniffed port, the domain is still found.
        let http = plan("10.0.0.1:1", 80).unwrap();
        assert_eq!(
            sniffer.sniff_tcp(http, &request[..20]),
            SniffStatus::NeedMore
        );
        assert_eq!(
            sniffer.finish_tcp(http, &request[..20]).unwrap().protocol,
            Protocol::Http
        );
        let SniffStatus::Matched(result) = sniffer.sniff_tcp(http, request) else {
            panic!("no result");
        };
        assert_eq!(result.domain.as_deref(), Some("a.example"));
    }
}

#[doc(hidden)]
pub mod fuzz {
    use super::*;

    pub fn fuzz_wire(data: &[u8]) {
        let _ = http::parse_http(data);
        let _ = tls::parse_tls_record(data);
        let _ = tls::parse_client_hello_handshake(data);
        let _ = detect::tcp(data, ProtocolSet::ALL);
        let _ = detect::udp(data, ProtocolSet::ALL);

        let mut reasm = quic::QuicReassembler::new();
        let _ = reasm.feed(data);
        if data.len() > 2 {
            let mid = data.len() / 2;
            let mut split_reasm = quic::QuicReassembler::new();
            let _ = split_reasm.feed(&data[..mid]);
            let _ = split_reasm.feed(&data[mid..]);
        }

        if let Ok(sniffer) = Sniffer::new(Config {
            enable: true,
            parse_pure_ip: true,
            force_dns_mapping: true,
            ..Config::default()
        }) {
            let src: SocketAddr = "10.0.0.2:54321".parse().unwrap();
            let dst_ip: IpAddr = "198.18.0.10".parse().unwrap();
            for port in [80u16, 443, 22] {
                let base_plan = sniffer.tcp_plan(src, Some(dst_ip), "198.18.0.10", port, true);
                if let Some(plan) =
                    sniffer.detect_tcp(base_plan, src, Some(dst_ip), port, ProtocolSet::ALL)
                {
                    let _ = sniffer.sniff_tcp(plan, data);
                    let _ = sniffer.finish_tcp(plan, data);
                }
            }
            let base_udp = sniffer.udp_plan(src, Some(dst_ip), "198.18.0.10", 443, true);
            if let Some(uplan) = sniffer.detect_udp(base_udp, src, Some(dst_ip), ProtocolSet::ALL) {
                let mut q = QuicSniffer::new(uplan);
                let _ = q.feed(&sniffer, data);
                let _ = q.finish();
            }
        }

        if let Ok(s) = std::str::from_utf8(data) {
            let _ = normalize_domain(s);
            let _ = DomainPattern::parse(s);
        }
    }
}
