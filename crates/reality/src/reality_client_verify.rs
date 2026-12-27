// SPDX-License-Identifier: MIT
// Adapted from cfal/shoes 0.3.2, Copyright (c) 2021-2023 Alex Lau. See ../LICENSE.
// REALITY certificate verification (HMAC and CertificateVerify)

use std::io;

use aws_lc_rs::hmac;
use aws_lc_rs::signature::{ED25519, ML_DSA_65, ParsedPublicKey, UnparsedPublicKey};
use subtle::ConstantTimeEq;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use super::reality_certificate::MLDSA65_PUBLIC_KEY_LEN;

/// Extract the DER-encoded certificate from a TLS 1.3 Certificate message
///
/// Certificate message structure:
/// - certificate_request_context (1 byte length + data)
/// - certificate_list length (3 bytes)
/// - For each certificate entry:
///   - cert_data length (3 bytes)
///   - cert_data (DER-encoded X.509 certificate)
///   - extensions length (2 bytes)
///   - extensions data
///
#[inline]
pub fn extract_certificate_der(certificate_message: &[u8]) -> io::Result<&[u8]> {
    // Skip handshake header (type + 3-byte length)
    if certificate_message.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Certificate message too short",
        ));
    }

    let mut pos = 4;

    // certificate_request_context length (1 byte)
    if pos >= certificate_message.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Certificate message truncated at context length",
        ));
    }
    let context_len = certificate_message[pos] as usize;
    pos = pos
        .checked_add(1 + context_len)
        .filter(|&p| p <= certificate_message.len())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Certificate message truncated at context",
            )
        })?;

    // certificate_list length (3 bytes)
    if pos + 3 > certificate_message.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Certificate message truncated at list length",
        ));
    }
    let list_len = u32::from_be_bytes([
        0,
        certificate_message[pos],
        certificate_message[pos + 1],
        certificate_message[pos + 2],
    ]) as usize;
    pos += 3;
    let list_end = pos
        .checked_add(list_len)
        .filter(|&end| end <= certificate_message.len())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Certificate list extends past Certificate message",
            )
        })?;

    // First certificate entry: cert_data length (3 bytes)
    if pos + 3 > list_end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Certificate message truncated at cert length",
        ));
    }
    let cert_len = u32::from_be_bytes([
        0,
        certificate_message[pos],
        certificate_message[pos + 1],
        certificate_message[pos + 2],
    ]) as usize;
    pos += 3;

    let cert_end = pos
        .checked_add(cert_len)
        .filter(|&end| end <= list_end)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Certificate message truncated at cert data",
            )
        })?;

    Ok(&certificate_message[pos..cert_end])
}

/// Verify the HMAC signature embedded in the REALITY certificate
///
/// In REALITY protocol, the server embeds HMAC-SHA512(auth_key, ed25519_public_key)
/// in the signature field of the certificate.
///
/// Uses x509-parser for robust extraction.
#[inline]
pub fn verify_certificate_hmac(cert_der: &[u8], auth_key: &[u8; 32]) -> io::Result<()> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to parse X.509 certificate: {}", e),
        )
    })?;

    let spki = cert.public_key();
    let pubkey_data: &[u8] = &spki.subject_public_key.data;
    let signature: &[u8] = &cert.signature_value.data;

    // Verify this is an Ed25519 public key (32 bytes)
    if pubkey_data.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Expected Ed25519 public key (32 bytes), got {} bytes",
                pubkey_data.len()
            ),
        ));
    }

    // Verify signature is exactly 64 bytes (HMAC-SHA512 output)
    if signature.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Expected 64-byte signature for HMAC-SHA512 verification, got {} bytes",
                signature.len()
            ),
        ));
    }

    // Compute expected HMAC: HMAC-SHA512(auth_key, ed25519_public_key)
    // Reference: sing-box reality_client.go lines 273-275
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let hmac_tag = hmac::sign(&hmac_key, pubkey_data);
    let expected_signature = hmac_tag.as_ref(); // Full 64 bytes

    // Compare full 64-byte signature with expected HMAC using constant-time comparison
    // to prevent timing attacks that could leak information about the expected signature
    if expected_signature.ct_eq(signature).unwrap_u8() == 0 {
        // HMAC mismatch - the certificate is not signed by a REALITY server.
        // Possible causes:
        // 1. Connection intercepted/MITM (received real certificate from target site)
        // 2. ISP traffic hijacking/redirection
        // 3. Misconfigured server (wrong keys)
        // 4. Connection to wrong server
        // Note: Unlike Xray-core, we don't fall back to X.509 validation and spider crawling.

        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Certificate HMAC verification failed - not a REALITY-signed certificate",
        ));
    }

    Ok(())
}

/// Extract the Ed25519 public key from a DER-encoded certificate
///
/// Returns the 32-byte Ed25519 public key.
#[inline]
pub fn extract_ed25519_public_key(cert_der: &[u8]) -> io::Result<[u8; 32]> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to parse X.509 certificate: {}", e),
        )
    })?;

    let spki = cert.public_key();
    let pubkey_data: &[u8] = &spki.subject_public_key.data;

    if pubkey_data.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Expected Ed25519 public key (32 bytes), got {} bytes",
                pubkey_data.len()
            ),
        ));
    }

    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(pubkey_data);
    Ok(public_key)
}

/// Parse CertificateVerify message and extract the signature
///
/// CertificateVerify structure:
/// - handshake_type (1 byte) = 0x0f
/// - length (3 bytes)
/// - signature_algorithm (2 bytes)
/// - signature_length (2 bytes)
/// - signature (variable)
///
/// Returns the signature bytes.
#[inline]
pub fn extract_certificate_verify_signature(cert_verify_message: &[u8]) -> io::Result<Vec<u8>> {
    // Minimum: 1 (type) + 3 (len) + 2 (alg) + 2 (sig len) + 64 (ed25519 sig) = 72
    if cert_verify_message.len() < 72 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "CertificateVerify message too short: {} bytes",
                cert_verify_message.len()
            ),
        ));
    }

    if cert_verify_message[0] != 0x0f {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Expected CertificateVerify type (0x0f), got 0x{:02x}",
                cert_verify_message[0]
            ),
        ));
    }

    // Skip handshake header (4 bytes)
    let pos = 4;

    // Signature algorithm (2 bytes)
    let sig_alg = u16::from_be_bytes([cert_verify_message[pos], cert_verify_message[pos + 1]]);

    // We only support Ed25519 (0x0807)
    if sig_alg != 0x0807 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "Unsupported signature algorithm: 0x{:04x}, expected Ed25519 (0x0807)",
                sig_alg
            ),
        ));
    }

    // Signature length (2 bytes)
    let sig_len =
        u16::from_be_bytes([cert_verify_message[pos + 2], cert_verify_message[pos + 3]]) as usize;

    // Ed25519 signatures are always 64 bytes
    if sig_len != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid Ed25519 signature length: {}, expected 64", sig_len),
        ));
    }

    // Extract signature
    let sig_start = pos + 4;
    if sig_start + sig_len > cert_verify_message.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CertificateVerify message truncated",
        ));
    }

    Ok(cert_verify_message[sig_start..sig_start + sig_len].to_vec())
}

/// Verify the CertificateVerify signature
///
/// This verifies that the server holds the private key corresponding to the
/// public key in the certificate. The signature is over:
///   64 spaces + "TLS 1.3, server CertificateVerify\0" + transcript_hash
///
/// # Arguments
/// * `public_key` - The Ed25519 public key from the certificate (32 bytes)
/// * `signature` - The signature from CertificateVerify message (64 bytes)
/// * `transcript_hash` - Hash of handshake messages up to (but not including) CertificateVerify
#[inline]
pub fn verify_certificate_verify_signature(
    public_key: &[u8; 32],
    signature: &[u8],
    transcript_hash: &[u8],
) -> io::Result<()> {
    if signature.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid signature length: {}, expected 64", signature.len()),
        ));
    }

    // Construct the signed content per RFC 8446 Section 4.4.3:
    // "  " * 64 + context_string + 0x00 + content
    let mut signed_content = Vec::with_capacity(64 + 34 + transcript_hash.len());
    signed_content.extend_from_slice(&[0x20u8; 64]); // 64 spaces
    signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed_content.push(0x00);
    signed_content.extend_from_slice(transcript_hash);

    // Verify the Ed25519 signature
    let public_key = UnparsedPublicKey::new(&ED25519, public_key);
    public_key.verify(&signed_content, signature).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "CertificateVerify signature verification failed",
        )
    })?;

    Ok(())
}

/// Verify the optional ML-DSA-65 signature stored in `certs[0].Extensions[0]`.
///
/// Matches `xtls/reality` & `Xray-core`: signs
/// `HMAC-SHA512(auth_key, ed25519_public_key || client_hello_handshake || server_hello_handshake)`.
pub fn verify_certificate_mldsa65(
    cert_der: &[u8],
    auth_key: &[u8; 32],
    ed25519_public_key: &[u8; 32],
    ch_sh_transcript: &[u8],
    verify_key: &[u8; MLDSA65_PUBLIC_KEY_LEN],
) -> io::Result<()> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Failed to parse X.509 certificate: {e}"),
        )
    })?;

    let ext = cert.extensions().first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Certificate missing ML-DSA-65 extension",
        )
    })?;

    let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let mut ctx = hmac::Context::with_key(&hmac_key);
    ctx.update(ed25519_public_key);
    ctx.update(ch_sh_transcript);
    let digest = ctx.sign();

    let parsed = ParsedPublicKey::new(&ML_DSA_65, verify_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid ML-DSA-65 public key"))?;
    parsed.verify_sig(digest.as_ref(), ext.value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Certificate ML-DSA-65 verification failed",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_certificate_der_rejects_cert_overflowing_declared_list() {
        // Handshake type 0x0b (Certificate), body len 12, context len 0,
        // certificate_list_len = 4, but cert_len = 6 (overflows list_end while fitting buffer).
        let msg = [
            0x0b, 0x00, 0x00, 12,   // handshake header
            0x00, // request context len = 0
            0x00, 0x00, 0x04, // certificate_list_len = 4
            0x00, 0x00, 0x06, // cert_len = 6 (> 4 - 3)
            0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        ];
        assert!(extract_certificate_der(&msg).is_err());
    }
}
