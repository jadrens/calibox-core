// Adapted from aimalygin/xray-rust. SPDX-License-Identifier: MPL-2.0
// See THIRD-PARTY.md and LICENSE-MPL-2.0 in the calibox-hy2 package.
use std::time::Duration;

use rand::{RngCore, rngs::OsRng, seq::SliceRandom};
use rustls::client::{
    ClientHelloAdvertisedSupportedGroups, ClientHelloAdvertisedSupportedVersions,
    ClientHelloCertificateCompressionAlgorithms, ClientHelloCipherSuites, ClientHelloContext,
    ClientHelloCustomizer, ClientHelloExactExtension, ClientHelloExactExtensions,
    ClientHelloExtensionOrder, ClientHelloExtensionPlan, ClientHelloKeySharePlan, ClientHelloPlan,
    ClientHelloRawExtensions, ClientHelloSupportedGroups, ClientHelloSupportedVersions,
};
use rustls::{CertificateCompressionAlgorithm, CipherSuite, Error as RustlsError, NamedGroup};

/// quic-go's `chromeMaxIdleTimeout`
pub(crate) const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// `chromeInitialMaxStreamData`, every stream's starting window
pub(crate) const INITIAL_STREAM_RECEIVE_WINDOW: u64 = 6_291_456;
/// `chromeInitialMaxData`, the connection's starting window
pub(crate) const INITIAL_CONNECTION_RECEIVE_WINDOW: u64 = 15_728_640;
/// `chromeMaxIncomingStreams`
pub(crate) const MAX_INCOMING_STREAMS: u64 = 100;
/// `chromeMaxIncomingUniStreams`
pub(crate) const MAX_INCOMING_UNI_STREAMS: u64 = 103;
/// `chromeInitialPacketSize`, the size of every Initial datagram
pub(crate) const INITIAL_PACKET_SIZE: u16 = 1250;
/// `ChromeConnectionIDLenInitial`, the first destination connection ID's
/// length; quic-go otherwise draws one between 8 and 20
pub(crate) const INITIAL_CONNECTION_ID_LEN: usize = 8;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_CERTIFICATE_COMPRESSION: u16 = 0x001b;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
/// ALPS at the newer codepoint, which uTLS's presets do not use
const EXT_APPLICATION_SETTINGS: u16 = 0x44cd;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// The spec's extensions in its own order, before the shuffle
const EXTENSIONS: [u16; 11] = [
    EXT_SERVER_NAME,
    EXT_SUPPORTED_GROUPS,
    EXT_SIGNATURE_ALGORITHMS,
    EXT_ALPN,
    EXT_CERTIFICATE_COMPRESSION,
    EXT_SUPPORTED_VERSIONS,
    EXT_PSK_KEY_EXCHANGE_MODES,
    EXT_KEY_SHARE,
    EXT_QUIC_TRANSPORT_PARAMETERS,
    EXT_APPLICATION_SETTINGS,
    EXT_ENCRYPTED_CLIENT_HELLO,
];

/// What rustls would add on its own and the spec does not carry
const DISABLED_EXTENSIONS: [u16; 5] = [
    EXT_STATUS_REQUEST,
    EXT_EC_POINT_FORMATS,
    EXT_EXTENDED_MASTER_SECRET,
    EXT_SESSION_TICKET,
    EXT_RENEGOTIATION_INFO,
];

/// The spec's signature algorithms, in its order
const SIGNATURE_ALGORITHMS: [u16; 9] = [
    0x0403, // ecdsa_secp256r1_sha256
    0x0804, // rsa_pss_rsae_sha256
    0x0401, // rsa_pkcs1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0805, // rsa_pss_rsae_sha384
    0x0501, // rsa_pkcs1_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0601, // rsa_pkcs1_sha512
    0x0201, // rsa_pkcs1_sha1
];

#[derive(Debug)]
pub(crate) struct ChromeQuicHello;

// ECH GREASE with fresh X25519 material for every handshake.
fn grease_ech() -> Vec<u8> {
    let mut rng = OsRng;
    let secret = x25519_dalek::EphemeralSecret::random_from_rng(OsRng);
    let public_key = x25519_dalek::PublicKey::from(&secret);
    let payload_size = 144 + 32 * (rng.next_u32() as u16 % 4);
    let mut body = vec![0, 0, 1, 0, 1, rng.next_u32() as u8, 0, 32];
    body.extend_from_slice(public_key.as_bytes());
    body.extend_from_slice(&payload_size.to_be_bytes());
    let start = body.len();
    body.resize(start + usize::from(payload_size), 0);
    rng.fill_bytes(&mut body[start..]);
    body
}

impl ClientHelloCustomizer for ChromeQuicHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, RustlsError> {
        if !context.is_quic {
            return Err(RustlsError::General(
                "the ChromeParrot ClientHello is a QUIC one".into(),
            ));
        }

        let mut order = EXTENSIONS;
        order.shuffle(&mut OsRng);
        let mut signatures = vec![0, (SIGNATURE_ALGORITHMS.len() * 2) as u8];
        for algorithm in SIGNATURE_ALGORITHMS {
            signatures.extend_from_slice(&algorithm.to_be_bytes());
        }
        let groups = vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ];

        let exact = vec![
            ClientHelloExactExtension::new(EXT_SIGNATURE_ALGORITHMS, signatures)?,
            ClientHelloExactExtension::new(EXT_ENCRYPTED_CLIENT_HELLO, grease_ech())?,
        ];
        let settings = rustls::client::ClientHelloRawExtension::new(
            EXT_APPLICATION_SETTINGS,
            vec![0, 3, 2, b'h', b'3'],
        )?;
        let plan = ClientHelloPlan::new()
            .with_cipher_suites(ClientHelloCipherSuites::try_from(vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ])?)
            .with_supported_versions(ClientHelloSupportedVersions::try_from(vec![
                rustls::ProtocolVersion::TLSv1_3,
            ])?)
            .with_advertised_supported_versions(ClientHelloAdvertisedSupportedVersions::try_from(
                vec![rustls::ProtocolVersion::TLSv1_3],
            )?)
            .with_supported_groups(ClientHelloSupportedGroups::try_from(groups.clone())?)
            .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(
                groups,
            )?)
            .with_key_share_plan(ClientHelloKeySharePlan::try_from(vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
            ])?)
            .with_certificate_compression_algorithms(
                ClientHelloCertificateCompressionAlgorithms::try_from(vec![
                    CertificateCompressionAlgorithm::Brotli,
                ])?,
            )
            .with_extensions(ClientHelloExtensionPlan::try_from(
                DISABLED_EXTENSIONS.to_vec(),
            )?)
            .with_extension_order(ClientHelloExtensionOrder::try_from(order.to_vec())?)
            .with_raw_extensions(ClientHelloRawExtensions::try_from(vec![settings])?)
            .with_exact_extensions(ClientHelloExactExtensions::try_from(exact)?);
        Ok(Some(plan))
    }
}

pub(crate) struct EmptyConnectionId;

impl quinn::ConnectionIdGenerator for EmptyConnectionId {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        quinn::ConnectionId::new(&[])
    }

    fn cid_len(&self) -> usize {
        0
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

pub(crate) fn configure(t: &mut quinn::TransportConfig) -> anyhow::Result<()> {
    t.chrome_parrot(true)
        .max_idle_timeout(Some(MAX_IDLE_TIMEOUT.try_into()?))
        .stream_receive_window(INITIAL_STREAM_RECEIVE_WINDOW.try_into()?)
        .receive_window(INITIAL_CONNECTION_RECEIVE_WINDOW.try_into()?)
        .max_concurrent_bidi_streams(MAX_INCOMING_STREAMS.try_into()?)
        .max_concurrent_uni_streams(MAX_INCOMING_UNI_STREAMS.try_into()?)
        .initial_mtu(INITIAL_PACKET_SIZE)
        .min_mtu(INITIAL_PACKET_SIZE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, sync::Arc};

    // Inspect the serialized ClientHello, including extensions emitted by rustls itself.
    #[test]
    fn quic_hello_extensions() -> anyhow::Result<()> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h3".to_vec()];
        config.client_hello_customizer = Some(Arc::new(ChromeQuicHello));
        config.resumption = rustls::client::Resumption::disabled();
        let mut connection = rustls::quic::ClientConnection::new(
            Arc::new(config),
            rustls::quic::Version::V1,
            "example.org".try_into()?,
            vec![1, 1, 30],
        )?;
        let mut hello = Vec::new();
        connection.write_hs(&mut hello);
        assert_eq!(hello[0], 1);
        // Handshake header, legacy version, random, and session id.
        let mut fields = &hello[39 + usize::from(hello[38])..];
        assert_eq!(&fields[..8], &[0, 6, 0x13, 1, 0x13, 2, 0x13, 3]);
        fields = &fields[8..];
        fields = &fields[1 + usize::from(fields[0])..];
        let size = u16::from_be_bytes([fields[0], fields[1]]);
        assert_eq!(usize::from(size), fields.len() - 2);
        fields = &fields[2..];
        let mut extensions = BTreeMap::new();
        while !fields.is_empty() {
            let kind = u16::from_be_bytes([fields[0], fields[1]]);
            let len = usize::from(u16::from_be_bytes([fields[2], fields[3]]));
            assert!(extensions.insert(kind, &fields[4..4 + len]).is_none());
            fields = &fields[4 + len..];
        }
        let mut expected = EXTENSIONS;
        expected.sort_unstable();
        assert_eq!(extensions.keys().copied().collect::<Vec<_>>(), expected);
        assert_eq!(extensions[&EXT_SUPPORTED_VERSIONS], &[2, 3, 4]);
        assert_eq!(extensions[&EXT_ALPN], &[0, 3, 2, b'h', b'3']);
        assert_eq!(extensions[&EXT_APPLICATION_SETTINGS], extensions[&EXT_ALPN]);
        assert_eq!(extensions[&EXT_QUIC_TRANSPORT_PARAMETERS], &[1, 1, 30]);
        assert_eq!(extensions[&EXT_CERTIFICATE_COMPRESSION], &[2, 0, 2]);
        assert_eq!(
            extensions[&EXT_SUPPORTED_GROUPS],
            &[0, 8, 0x11, 0xec, 0, 29, 0, 23, 0, 24]
        );
        let ech = extensions[&EXT_ENCRYPTED_CLIENT_HELLO];
        assert_eq!(&ech[..5], &[0, 0, 1, 0, 1]);
        assert_eq!(
            ech.len(),
            42 + usize::from(u16::from_be_bytes([ech[40], ech[41]]))
        );
        Ok(())
    }
}
