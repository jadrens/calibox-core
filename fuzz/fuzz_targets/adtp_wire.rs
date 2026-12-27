#![no_main]

use bytes::Bytes;
use calibox_adtp::{
    CipherSuite, SimdMode,
    crypto::{DirectionKeys, decode_pn_u32},
    dgram_mux::FragmentAssembler,
    fec::{FecDecoder, unframe_source_symbol},
    wire::{
        Capabilities, Frame, PacketHeader, PacketType, decode_extensions, decode_frames,
        decode_frames_bytes, decode_varint, open_client_hello, open_data_packet_bytes,
        open_retry_packet, open_server_hello, open_version_negotiation, parse_client_hello_header,
    },
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_varint(data);
    let _ = PacketHeader::decode(data);
    let _ = PacketHeader::split_packet(data);
    let _ = decode_extensions(data);
    let _ = Capabilities::decode(data);
    let _ = parse_client_hello_header(data);

    let secret = [0x3C; 32];
    let mac_key = [0x7E; 32];
    let none_keys = DirectionKeys::none();
    let chacha_keys = DirectionKeys::from_secret(CipherSuite::ChaCha20Poly1305, &secret, "fuzz");
    let lite_keys = DirectionKeys::from_secret(CipherSuite::ChaCha8Lite, &secret, "fuzz");

    let _ = open_client_hello(data, None, None);
    let _ = open_client_hello(data, None, Some(&mac_key));
    let _ = open_client_hello(data, Some(&chacha_keys), None);

    let _ = open_server_hello(data, None, None);
    let _ = open_server_hello(data, None, Some(&mac_key));
    let _ = open_server_hello(data, Some(&chacha_keys), None);

    let _ = open_version_negotiation(data);
    let _ = open_retry_packet(data);

    let bytes = Bytes::copy_from_slice(data);
    for pkt_type in [PacketType::Short, PacketType::EarlyData] {
        for keys in [&none_keys, &chacha_keys, &lite_keys] {
            let _ = open_data_packet_bytes(pkt_type, keys, |pn| decode_pn_u32(1024, pn), &bytes);
        }
    }

    // Differential check: slice frame decoder and zero-copy Bytes frame decoder must agree.
    let res_slice = decode_frames(data);
    let res_bytes = decode_frames_bytes(&bytes);
    assert_eq!(res_slice.is_ok(), res_bytes.is_ok());
    if let (Ok(f_a), Ok(f_b)) = (res_slice, res_bytes) {
        assert_eq!(f_a, f_b);
        let mut fec = FecDecoder::new(SimdMode::Auto);
        let mut asm = FragmentAssembler::default();
        for (idx, frame) in f_a.into_iter().take(64).enumerate() {
            match frame {
                Frame::FecSource { sn } => {
                    let _ = fec.on_source(sn, idx as u64, &data[..data.len().min(512)]);
                }
                Frame::FecRepair(repair) => {
                    let _ = fec.on_repair(&repair);
                }
                Frame::Datagram { data: dgram } => {
                    let _ = asm.feed(dgram);
                }
                _ => {}
            }
        }
    }

    let _ = unframe_source_symbol(data);

    let mut asm = FragmentAssembler::default();
    let _ = asm.feed(bytes.clone());
    if data.len() > 16 {
        let mid = data.len() / 2;
        let _ = asm.feed(bytes.slice(..mid));
        let _ = asm.feed(bytes.slice(mid..));
    }

    calibox_adtp::fuzz::fuzz_quic_carrier(data);
});
