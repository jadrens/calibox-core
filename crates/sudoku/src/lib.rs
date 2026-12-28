// SPDX-License-Identifier: GPL-3.0-or-later
// Sudoku v2 (tsudoku, protocol "tsudoku/1") proxy transport for Calibox.
// Ported from github.com/SUDOKU-ASCII/tsudoku and github.com/MetaCubeX/mihomo (GPL-3.0).
// See ../THIRD-PARTY.md for upstream attribution.

pub mod codec;
pub mod config;
pub mod conn;
pub mod crypto;
pub mod handshake;
pub mod httpht;
pub mod inbound;
pub mod keys;
pub mod link;
pub mod mux;
pub mod outbound;
pub mod packet;
pub mod quic;

#[cfg(test)]
mod tests;

pub use config::{
    ClientTls, FallbackTarget, HttpMaskInbound, HttpMaskOutbound, Inbound, Proxy, TableType,
    UdpMode, User,
};
pub use inbound::{prepare, prepare_with_interface, prepare_with_sockets, serve};
pub use keys::{Credential, GeneratedKeys, PrivateKey, PublicKey, Uid, derive_keys, generate_keys};
pub use link::{LinkConfig, format_link, parse_link};
pub use outbound::Outbound;

#[doc(hidden)]
pub mod fuzz {
    use std::sync::{Arc, OnceLock};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use crate::codec::{
        AsciiTable, Datagrams, Dir, Keys, Layout, PackedDecoder, PackedEncoder, layout_of,
    };
    use crate::handshake::{ClientHandshake, PendingClientHello, ServerHandshake};
    use crate::httpht::{Token, derive_token_key};
    use crate::keys::{Credential, PrivateKey, PublicKey, derive_keys};
    use crate::link::parse_link;
    use crate::mux::fuzz_frames;
    use crate::packet::Packets;

    struct Fixture {
        server: ServerHandshake,
        client_dense: ClientHandshake,
        client_low: ClientHandshake,
        pending_dense: PendingClientHello,
        pending_low: PendingClientHello,
        ascii: AsciiTable,
        dgram_dense: Arc<Datagrams>,
        dgram_low: Arc<Datagrams>,
        token_key: [u8; 32],
    }

    static FIXTURE: OnceLock<Fixture> = OnceLock::new();

    fn fixture() -> &'static Fixture {
        FIXTURE.get_or_init(|| {
            let server_priv = URL_SAFE_NO_PAD.encode([0x11u8; 32]);
            let user_priv = URL_SAFE_NO_PAD.encode([0x22u8; 32]);
            let server_keys = derive_keys(&server_priv).expect("valid fuzz server key");
            let user_keys = derive_keys(&user_priv).expect("valid fuzz user key");
            let server = ServerHandshake::new(
                &server_keys.private_key,
                &[(user_keys.credential.clone(), 0)],
                0.0,
            )
            .expect("valid fuzz server handshake");
            let client_dense = ClientHandshake::new(
                &server_keys.public_key,
                &user_keys.private_key,
                0.0,
                Layout::Dense,
            )
            .expect("valid fuzz dense client handshake");
            let client_low = ClientHandshake::new(
                &server_keys.public_key,
                &user_keys.private_key,
                0.0,
                Layout::LowEntropy,
            )
            .expect("valid fuzz low-entropy client handshake");
            let pending_dense = client_dense
                .start_hello(0)
                .expect("valid dense client hello");
            let pending_low = client_low
                .start_hello(0)
                .expect("valid low-entropy client hello");
            let ascii = AsciiTable::new(&[0x33u8; 32], "tsudoku ascii fuzz");
            let keys = Keys {
                up: &[0x44u8; 32],
                down: &[0x55u8; 32],
            };
            let dgram_dense = Arc::new(Datagrams::new(keys, Dir::Up, Layout::Dense));
            let dgram_low = Arc::new(Datagrams::new(keys, Dir::Up, Layout::LowEntropy));
            let token_key = derive_token_key(&server_keys.public_key);
            Fixture {
                server,
                client_dense,
                client_low,
                pending_dense,
                pending_low,
                ascii,
                dgram_dense,
                dgram_low,
                token_key,
            }
        })
    }

    pub fn fuzz_wire(data: &[u8]) {
        let fix = fixture();

        let _ = fix.server.accept_packet(data);
        let _ = fix
            .client_dense
            .verify_server_hello_packet(&fix.pending_dense, data);
        let _ = fix
            .client_low
            .verify_server_hello_packet(&fix.pending_low, data);

        let bounded = &data[..data.len().min(4096)];
        for layout in [Layout::Dense, Layout::LowEntropy] {
            let mut dec = fix.ascii.decoder(layout);
            let mut out = vec![0u8; bounded.len()];
            if let Ok((n, used)) = dec.decode(&mut out, bounded) {
                assert!(used <= bounded.len());
                assert!(n <= out.len());
                assert!(n <= used / 4);
            }
        }

        let sample = &data[..data.len().min(128)];
        let layout = if data.first().copied().unwrap_or(0) & 1 == 0 {
            Layout::Dense
        } else {
            Layout::LowEntropy
        };

        let mut ascii_wire = Vec::new();
        fix.ascii
            .encoder(layout, 0.0)
            .append(&mut ascii_wire, sample);
        if !sample.is_empty() {
            assert_eq!(layout_of(ascii_wire[0]), layout);
        }
        let mut ascii_out = vec![0u8; sample.len()];
        let (n, used) = fix
            .ascii
            .decoder(layout)
            .decode(&mut ascii_out, &ascii_wire)
            .expect("encoded ascii stream must decode");
        assert_eq!((n, used), (sample.len(), ascii_wire.len()));
        assert_eq!(&ascii_out[..n], sample);

        let keys = Keys {
            up: &[0x44u8; 32],
            down: &[0x55u8; 32],
        };
        let aligned = &bounded[..bounded.len() - (bounded.len() % 5)];
        for l in [Layout::Dense, Layout::LowEntropy] {
            let mut dec = PackedDecoder::new(keys, Dir::Up, l);
            let mut out = vec![0u8; (aligned.len() / 5) * 4];
            if let Ok(n) = dec.decode(&mut out, aligned) {
                assert!(n <= out.len());
            }
        }

        let mut packed_wire = Vec::new();
        PackedEncoder::new(keys, Dir::Up, layout, 0.0).append(&mut packed_wire, sample);
        assert_eq!(packed_wire.len() % 5, 0);
        let mut packed_out = vec![0u8; (packed_wire.len() / 5) * 4];
        let packed_n = PackedDecoder::new(keys, Dir::Up, layout)
            .decode(&mut packed_out, &packed_wire)
            .expect("encoded packed stream must decode");
        assert_eq!(&packed_out[..packed_n], sample);

        for dg in [&fix.dgram_dense, &fix.dgram_low] {
            let mut out = vec![0u8; (aligned.len() / 5) * 4];
            if let Ok(n) = dg.decode(&mut out, aligned) {
                assert!(n <= out.len());
            }
        }

        let rx_pkts = Packets::new_server(&[0x44u8; 32], &[0x55u8; 32], [0x66u8; 32], layout, 0.0);
        if let Some(decoded) = rx_pkts.decode(bounded) {
            assert!(decoded.len() <= bounded.len());
        }
        if !sample.is_empty() {
            let tx_pkts = Packets::new_client(&[0x44u8; 32], layout, 0.0);
            let wires = tx_pkts.encode(sample);
            assert!(!wires.is_empty());
            let mut reassembled = None;
            for w in &wires {
                assert_eq!(w.len() % 5, 0);
                if let Some(msg) = rx_pkts.decode(w) {
                    reassembled = Some(msg);
                }
            }
            assert_eq!(reassembled.as_deref(), Some(sample));
        }

        fuzz_frames(bounded);

        if let Ok(text) = std::str::from_utf8(bounded) {
            let _ = Token::parse(&fix.token_key, text);
            let _ = PublicKey::parse(text);
            let _ = PrivateKey::parse(text);
            let _ = Credential::parse(text);
            let _ = parse_link(text);
        }
        if data.len() >= 21 {
            let tok = Token {
                sid: data[..16].try_into().expect("16 bytes"),
                kind: data[16],
                seq: u32::from_be_bytes([data[17], data[18], data[19], data[20]]),
            };
            let encoded = tok.encode(&fix.token_key);
            let known = tok.kind <= crate::httpht::KIND_PULL;
            assert_eq!(Token::parse(&fix.token_key, &encoded), known.then_some(tok));
        }
    }
}
