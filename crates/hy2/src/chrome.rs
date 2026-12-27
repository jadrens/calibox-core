// Adapted from aimalygin/xray-rust. SPDX-License-Identifier: MPL-2.0
// See THIRD-PARTY.md and LICENSE-MPL-2.0 in the calibox-hy2 package.
use std::time::Duration;

use calibox_chrome_quic::*;
use rand::{rngs::OsRng, seq::SliceRandom};
use rustls::client::{
    ClientHelloAdvertisedSupportedGroups, ClientHelloAdvertisedSupportedVersions,
    ClientHelloCertificateCompressionAlgorithms, ClientHelloCipherSuites, ClientHelloContext,
    ClientHelloCustomizer, ClientHelloExactExtension, ClientHelloExactExtensions,
    ClientHelloExtensionOrder, ClientHelloExtensionPlan, ClientHelloKeySharePlan, ClientHelloPlan,
    ClientHelloRawExtensions, ClientHelloSupportedGroups, ClientHelloSupportedVersions,
};
use rustls::{CertificateCompressionAlgorithm, CipherSuite, Error as RustlsError, NamedGroup};

const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// What rustls would add on its own and the spec does not carry
const DISABLED_EXTENSIONS: [u16; 5] = [
    EXT_STATUS_REQUEST,
    EXT_EC_POINT_FORMATS,
    EXT_EXTENDED_MASTER_SECRET,
    EXT_SESSION_TICKET,
    EXT_RENEGOTIATION_INFO,
];

#[derive(Debug)]
pub(crate) struct ChromeQuicHello;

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
        let groups: Vec<_> = SUPPORTED_GROUPS.map(NamedGroup::from).into();

        let exact = vec![
            ClientHelloExactExtension::new(EXT_SIGNATURE_ALGORITHMS, signatures)?,
            ClientHelloExactExtension::new(EXT_ENCRYPTED_CLIENT_HELLO, grease_ech())?,
        ];
        let settings = rustls::client::ClientHelloRawExtension::new(
            EXT_APPLICATION_SETTINGS,
            H3_PROTOCOLS.to_vec(),
        )?;
        let trust_anchors = rustls::client::ClientHelloRawExtension::new(
            EXT_TRUST_ANCHORS,
            TRUST_ANCHORS_BODY.to_vec(),
        )?;
        let plan = ClientHelloPlan::new()
            .with_cipher_suites(ClientHelloCipherSuites::try_from(
                CIPHER_SUITES.map(CipherSuite::from).to_vec(),
            )?)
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
            .with_key_share_plan(ClientHelloKeySharePlan::try_from(
                KEY_SHARES.map(NamedGroup::from).to_vec(),
            )?)
            .with_certificate_compression_algorithms(
                ClientHelloCertificateCompressionAlgorithms::try_from(vec![
                    CertificateCompressionAlgorithm::from(CERTIFICATE_COMPRESSION),
                ])?,
            )
            .with_extensions(ClientHelloExtensionPlan::try_from(
                DISABLED_EXTENSIONS.to_vec(),
            )?)
            .with_extension_order(ClientHelloExtensionOrder::try_from(order.to_vec())?)
            .with_raw_extensions(ClientHelloRawExtensions::try_from(vec![
                settings,
                trust_anchors,
            ])?)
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
        assert_eq!(extensions[&EXT_TRUST_ANCHORS], &TRUST_ANCHORS_BODY[..]);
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
