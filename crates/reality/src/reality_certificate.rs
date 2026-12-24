// SPDX-License-Identifier: MIT
// Adapted from cfal/shoes 0.3.2, Copyright (c) 2021-2023 Alex Lau. See ../LICENSE.
use aws_lc_rs::hmac;
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair,
};
use rcgen::SignatureAlgorithm;
use std::io::{Error, ErrorKind, Result};

/// Length of an ML-DSA-65 seed in bytes (FIPS 204).
pub const MLDSA65_SEED_LEN: usize = 32;
/// Length of an ML-DSA-65 public key in bytes.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// Length of an ML-DSA-65 signature in bytes.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Derive the 1952-byte ML-DSA-65 public key from a 32-byte seed.
pub fn mldsa65_public_key(seed: &[u8; MLDSA65_SEED_LEN]) -> Result<[u8; MLDSA65_PUBLIC_KEY_LEN]> {
    let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "Invalid ML-DSA-65 seed"))?;
    key_pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| Error::other("Unexpected ML-DSA-65 public key length"))
}

/// Validate a 1952-byte ML-DSA-65 public verification key.
pub fn validate_mldsa65_verify(key: &[u8; MLDSA65_PUBLIC_KEY_LEN]) -> Result<()> {
    ParsedPublicKey::new(&ML_DSA_65, key)
        .map(|_| ())
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "Invalid ML-DSA-65 public key"))
}

/// A signing key that computes HMAC-SHA512(auth_key, public_key) as the "signature".
///
/// This implements rcgen's SigningKey trait but ignores the TBS (to-be-signed) data,
/// instead computing the REALITY HMAC. This allows rcgen to place our HMAC directly
/// into the certificate signature field.
struct HmacSigningKey {
    /// The HMAC key derived from auth_key
    hmac_key: hmac::Key,
    /// The Ed25519 public key bytes (32 bytes)
    public_key: [u8; 32],
}

impl rcgen::SigningKey for HmacSigningKey {
    fn sign(&self, _msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        // Ignore the TBS data - compute HMAC-SHA512(auth_key, public_key)
        let tag = hmac::sign(&self.hmac_key, &self.public_key);
        Ok(tag.as_ref().to_vec())
    }
}

impl rcgen::PublicKeyData for HmacSigningKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

/// Generate HMAC-signed Ed25519 certificate.
///
/// This creates a minimal X.509 certificate where:
/// - The public key is a real Ed25519 public key
/// - The signature is HMAC-SHA512(auth_key, public_key) instead of a real signature
/// - When `mldsa65` is provided (`(seed, client_hello_handshake, server_hello_handshake)`),
///   an X.509 extension with OID `0.0` at `Extensions[0]` carries the ML-DSA-65 signature
///   over `HMAC-SHA512(auth_key, ed25519_public_key || client_hello || server_hello)`.
///
/// The returned Ed25519KeyPair is used for:
/// 1. Its public key goes in the certificate (and HMAC is computed over it)
/// 2. Its private key signs the CertificateVerify message during TLS handshake
///
/// The client verifies the HMAC, optional ML-DSA-65 extension, and CertificateVerify signature.
///
/// Returns the certificate (call `.der()` to get DER bytes) and the signing keypair.
pub fn generate_hmac_certificate(
    auth_key: &[u8; 32],
    hostname: &str,
    mldsa65: Option<(&[u8; MLDSA65_SEED_LEN], &[u8], &[u8])>,
) -> Result<(rcgen::Certificate, Ed25519KeyPair)> {
    // Keypair is needed for CertificateVerify signing
    let ed25519_keypair = Ed25519KeyPair::generate()
        .map_err(|_| Error::other("Failed to generate Ed25519 keypair"))?;

    let public_key: [u8; 32] = ed25519_keypair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| Error::new(ErrorKind::InvalidData, "Ed25519 public key is not 32 bytes"))?;

    let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);

    // Create minimal certificate params matching reference implementation
    let mut params = rcgen::CertificateParams::default();
    if let Some((seed, client_hello_handshake, server_hello_handshake)) = mldsa65 {
        let mut ctx = hmac::Context::with_key(&hmac_key);
        ctx.update(&public_key);
        ctx.update(client_hello_handshake);
        ctx.update(server_hello_handshake);
        let digest = ctx.sign();

        let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "Invalid ML-DSA-65 seed"))?;
        let mut signature = vec![0u8; MLDSA65_SIGNATURE_LEN];
        let sig_len = key_pair
            .sign(digest.as_ref(), &mut signature)
            .map_err(|_| Error::other("Failed to sign certificate with ML-DSA-65"))?;
        signature.truncate(sig_len);

        // Xray-core inspects certs[0].Extensions[0], and rcgen serializes SANs
        // before custom_extensions, so keep subject_alt_names empty here.
        params.subject_alt_names = Vec::new();
        params.use_authority_key_identifier_extension = false;
        params.is_ca = rcgen::IsCa::NoCa;
        params.custom_extensions =
            vec![rcgen::CustomExtension::from_oid_content(&[0, 0], signature)];
    } else {
        // Reference impl doesn't have a hostname, but we set it anyway
        params.subject_alt_names =
            vec![rcgen::SanType::DnsName(hostname.try_into().map_err(
                |_| Error::new(ErrorKind::InvalidInput, "Invalid hostname"),
            )?)];
    }
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(rcgen::SerialNumber::from(vec![0u8]));

    let hmac_signer = HmacSigningKey {
        hmac_key,
        public_key,
    };

    let cert = params
        .self_signed(&hmac_signer)
        .map_err(|e| Error::other(format!("Failed to create certificate: {e}")))?;

    Ok((cert, ed25519_keypair))
}
