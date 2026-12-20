//! Tests for ML-DSA-65 certificate signing/verification and client version bounds.
use crate::{
    MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SEED_LEN, MLDSA65_SIGNATURE_LEN, RealityClientConfig,
    RealityClientConnection, RealityServerConfig, RealityServerConnection,
    hybrid_tests::{configs, flush_client, flush_server},
    mldsa65_public_key,
    reality_certificate::generate_hmac_certificate,
    reality_client_verify::verify_certificate_mldsa65,
    validate_mldsa65_verify,
};
use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

fn run_handshake(
    client_config: RealityClientConfig,
    server_config: RealityServerConfig,
    hybrid: bool,
) -> io::Result<()> {
    let mut client = RealityClientConnection::with_hybrid(client_config, hybrid)?;
    let hello = flush_client(&mut client);
    let mut server = RealityServerConnection::new(server_config)?;
    server.validate_client_hello(&hello)?;
    server.build_server_response(vec![])?;
    let flight = flush_server(&mut server);
    client.read_tls(&mut flight.as_slice())?;
    client.process_new_packets()?;
    let finished = flush_client(&mut client);
    server.read_tls(&mut finished.as_slice())?;
    server.process_new_packets()?;
    assert!(!client.is_handshaking() && !server.is_handshaking());
    client.writer().write_all(b"ping")?;
    let data = flush_client(&mut client);
    server.read_tls(&mut data.as_slice())?;
    server.process_new_packets()?;
    let mut got = [0; 4];
    server.reader().read_exact(&mut got)?;
    assert_eq!(&got, b"ping");
    Ok(())
}

#[test]
fn mldsa65_public_key_matches_go_fips204_vector() {
    let seed: [u8; MLDSA65_SEED_LEN] = std::array::from_fn(|i| (i + 1) as u8);
    let public_key = mldsa65_public_key(&seed).unwrap();
    assert_eq!(public_key.len(), MLDSA65_PUBLIC_KEY_LEN);
    assert_eq!(
        &public_key[..16],
        &[
            0xb0, 0xea, 0xd7, 0x80, 0xaf, 0x27, 0xb7, 0xf9, 0x74, 0x53, 0x2c, 0xd8, 0x5b, 0xf3,
            0xf8, 0x60,
        ]
    );
    assert_eq!(
        &public_key[public_key.len() - 16..],
        &[
            0xc8, 0x65, 0x52, 0xf5, 0x75, 0xf1, 0xad, 0x74, 0xd9, 0x0c, 0xde, 0x8b, 0xe2, 0xa9,
            0x3e, 0xc1,
        ]
    );
    assert!(validate_mldsa65_verify(&public_key).is_ok());
}

#[test]
fn certificate_places_mldsa65_signature_at_first_extension() {
    let auth_key = [0x42u8; 32];
    let seed = [0x11u8; MLDSA65_SEED_LEN];
    let verify_key = mldsa65_public_key(&seed).unwrap();
    let ch = b"client-hello-handshake";
    let sh = b"server-hello-handshake";

    let (cert, keypair) =
        generate_hmac_certificate(&auth_key, "cover.example", Some((&seed, ch, sh))).unwrap();
    let cert_der = cert.der();
    let (_, parsed) = X509Certificate::from_der(cert_der).unwrap();
    assert_eq!(parsed.extensions().len(), 1);
    // ASN.1 DER encodes OID 0.0 (40*0 + 0) as the single content byte 0x00.
    assert_eq!(parsed.extensions()[0].oid.as_bytes(), &[0]);
    assert!(!parsed.extensions()[0].critical);
    assert_eq!(parsed.extensions()[0].value.len(), MLDSA65_SIGNATURE_LEN);

    let ed25519_pub: [u8; 32] = aws_lc_rs::signature::KeyPair::public_key(&keypair)
        .as_ref()
        .try_into()
        .unwrap();
    let transcript = [ch.as_slice(), sh.as_slice()].concat();
    assert!(
        verify_certificate_mldsa65(cert_der, &auth_key, &ed25519_pub, &transcript, &verify_key)
            .is_ok()
    );

    let wrong_transcript = [b"X".as_slice(), &transcript[1..]].concat();
    let err = verify_certificate_mldsa65(
        cert_der,
        &auth_key,
        &ed25519_pub,
        &wrong_transcript,
        &verify_key,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    let wrong_auth = [0x43u8; 32];
    let err = verify_certificate_mldsa65(
        cert_der,
        &wrong_auth,
        &ed25519_pub,
        &transcript,
        &verify_key,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    let wrong_verify = mldsa65_public_key(&[0x12u8; MLDSA65_SEED_LEN]).unwrap();
    let err = verify_certificate_mldsa65(
        cert_der,
        &auth_key,
        &ed25519_pub,
        &transcript,
        &wrong_verify,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    // Flipping a byte inside the DER-encoded ML-DSA-65 extension value must fail verification.
    let mut tampered_der = cert_der.to_vec();
    let sig_pos = tampered_der
        .windows(parsed.extensions()[0].value.len())
        .position(|w| w == parsed.extensions()[0].value)
        .unwrap();
    tampered_der[sig_pos + 10] ^= 0xff;
    let err = verify_certificate_mldsa65(
        &tampered_der,
        &auth_key,
        &ed25519_pub,
        &transcript,
        &verify_key,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    let (no_ext_cert, no_ext_keypair) =
        generate_hmac_certificate(&auth_key, "cover.example", None).unwrap();
    let no_ext_pub: [u8; 32] = aws_lc_rs::signature::KeyPair::public_key(&no_ext_keypair)
        .as_ref()
        .try_into()
        .unwrap();
    let err = verify_certificate_mldsa65(
        no_ext_cert.der(),
        &auth_key,
        &no_ext_pub,
        &transcript,
        &verify_key,
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn mldsa65_handshake_accepts_matching_and_rejects_mismatched() {
    let seed = [0x21u8; MLDSA65_SEED_LEN];
    let verify_key = Arc::new(mldsa65_public_key(&seed).unwrap());
    let wrong_verify_key = Arc::new(mldsa65_public_key(&[0x22u8; MLDSA65_SEED_LEN]).unwrap());

    for hybrid in [true, false] {
        let (mut client_cfg, mut server_cfg) = configs();
        server_cfg.mldsa65_seed = Some(seed);
        client_cfg.mldsa65_verify = Some(verify_key.clone());
        run_handshake(client_cfg, server_cfg, hybrid).unwrap();
    }

    // Server signing with ML-DSA-65 stays compatible with clients without mldsa65-verify.
    let (client_cfg, mut server_cfg) = configs();
    server_cfg.mldsa65_seed = Some(seed);
    run_handshake(client_cfg, server_cfg, true).unwrap();

    // Client requiring ML-DSA-65 rejects server without mldsa65-seed.
    let (mut client_cfg, server_cfg) = configs();
    client_cfg.mldsa65_verify = Some(verify_key);
    let err = run_handshake(client_cfg, server_cfg, true).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    // Client rejects mismatched ML-DSA-65 key.
    let (mut client_cfg, mut server_cfg) = configs();
    server_cfg.mldsa65_seed = Some(seed);
    client_cfg.mldsa65_verify = Some(wrong_verify_key);
    let err = run_handshake(client_cfg, server_cfg, true).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn client_version_bounds_accept_and_reject_as_configured() {
    for (min, max, expected_ok) in [
        (Some([26, 3, 27]), Some([26, 3, 27]), true),
        (Some([25, 0, 0]), Some([27, 0, 0]), true),
        (Some([26, 3, 28]), None, false),
        (None, Some([26, 3, 26]), false),
    ] {
        let (client_cfg, mut server_cfg) = configs();
        server_cfg.min_client_version = min;
        server_cfg.max_client_version = max;
        let res = run_handshake(client_cfg, server_cfg, true);
        if expected_ok {
            assert!(res.is_ok(), "expected ok for {min:?}..={max:?}: {res:?}");
        } else {
            let err = res.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        }
    }
}
