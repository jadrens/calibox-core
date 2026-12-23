pub mod config;
mod handler;
pub mod http_evasion;
pub mod quic;
pub mod syn_bait;
pub mod tcp_desync;
pub mod tls_split;

#[cfg(test)]
mod tests;

pub use config::{
    ClientHelloSplitPosition, DirectLabCongestion, DirectLabOptions, HappyEyeballsOptions,
    HttpCrlfPrefixOptions, HttpHostEvasionMode, HttpHostEvasionOptions, MAX_SYN_BAIT_LEN,
    QuicAckPrefixOptions, QuicCryptoBogusFrameOptions, QuicCryptoSplitOptions, QuicDualSniOptions,
    QuicReservedBits, QuicSniPunycodeHexOptions, QuicTransformConfig, SplitPoint, SynBaitOptions,
    SynBaitPayload, TcpOobOptions, TcpPipelineConfig, TcpSplitOptions,
    TlsRecordClientHelloSplitOptions, TlsServerNameOptions, TlsServerNameType,
};
pub use handler::{DirectLab, DirectLabDialer};
pub use http_evasion::{
    MAX_HTTP_HEADER_LEN, apply_http_crlf_prefix, apply_http_host_evasion, find_http_host_range,
    is_http_request, is_http_request_prefix, transform_http_request,
};
pub use quic::{
    QuicTransformAssociation, inspect_quic_initial_header, rewrite_quic_initial_reserved_bits,
    transform_quic_initial_datagram,
};
pub use tcp_desync::{DirectLabTcpStream, OobSendFn, resolve_tcp_cut_points};
pub use tls_split::{
    ClientHelloLayout, TlsRecordSplitStream, encode_punycode_hex_sni, rewrite_client_hello_sni,
    split_client_hello_record, transform_client_hello_record,
};
