//! REALITY record layer adapted from cfal/shoes 0.3.2 (MIT, see LICENSE).
//! Only the synchronous handshake and record codecs are included. calibox-core owns
//! routing, transport I/O, authentication policy and the application protocol.
#![forbid(unsafe_code)]
mod buf_reader;
mod common;
pub mod fingerprint;
#[cfg(test)]
mod fingerprint_tests;
#[cfg(test)]
mod hybrid_tests;
pub mod in_place;
#[cfg(test)]
mod in_place_tests;
#[cfg(test)]
mod mldsa65_tests;
#[cfg(test)]
mod post_handshake_tests;
mod reality_aead;
mod reality_auth;
mod reality_certificate;
mod reality_cipher_suite;
mod reality_client_connection;
mod reality_client_verify;
mod reality_io_state;
mod reality_reader_writer;
mod reality_records;
mod reality_server_connection;
mod reality_tls13_keys;
mod reality_tls13_messages;
mod reality_util;
mod slide_buffer;

pub use reality_certificate::{
    MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SEED_LEN, MLDSA65_SIGNATURE_LEN, mldsa65_public_key,
    validate_mldsa65_verify,
};
pub use reality_client_connection::{
    DEFAULT_CLIENT_VERSION, RealityClientConfig, RealityClientConnection,
};
pub use reality_server_connection::{RealityServerConfig, RealityServerConnection};
pub use reality_tls13_messages::probe_client_hello;

fn allocate_vec(size: usize) -> Vec<u8> {
    vec![0; size]
}

#[doc(hidden)]
pub mod fuzz {
    use super::*;

    pub fn fuzz_wire(data: &[u8]) {
        if let Ok(s) = std::str::from_utf8(data) {
            let _ = probe_client_hello(s);
        }
        let _ = in_place::Offer::parse(data);
        let _ = in_place::InPlace::new(&[0x11; 32], &[0x22; 32], data);
        let _ = reality_util::extract_client_random(data);
        let _ = reality_util::extract_session_id_slice(data);
        let _ = reality_util::extract_server_cipher_suite(data);
        let _ = reality_util::extract_client_cipher_suites(data);
        let _ = reality_util::extract_client_key_shares(data);
        let _ = reality_util::extract_server_key_share(data);
        let _ = reality_client_verify::extract_certificate_der(data);
        let _ = reality_client_verify::verify_certificate_hmac(data, &[0x33; 32]);
        let _ = reality_client_verify::extract_ed25519_public_key(data);
        let _ = reality_client_verify::extract_certificate_verify_signature(data);

        if data.len() <= u16::MAX as usize
            && let Ok(key) = reality_aead::AeadKey::new(
                reality_cipher_suite::CipherSuite::AES_128_GCM_SHA256,
                &[0x44; 16],
            )
        {
            let mut buf = data.to_vec();
            let mut seq = 0u64;
            let mut dec = reality_records::RecordDecryptor::new(&key, &[0x55; 12], &mut seq);
            let _ = dec.decrypt_record_in_place(&mut buf, data.len() as u16);
        }
    }
}
