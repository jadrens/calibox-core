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
