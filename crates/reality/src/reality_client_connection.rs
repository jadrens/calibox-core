// SPDX-License-Identifier: MIT
// Adapted from cfal/shoes 0.3.2, Copyright (c) 2021-2023 Alex Lau. See ../LICENSE.
// REALITY client connection with rustls-compatible API

use std::io::{self, Read, Write};
use std::sync::Arc;

use aws_lc_rs::{agreement, digest};
use rand::Rng;

use super::common::{
    ALERT_DESC_CLOSE_NOTIFY, ALERT_LEVEL_WARNING, CIPHERTEXT_READ_BUF_CAPACITY, CONTENT_TYPE_ALERT,
    CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC, CONTENT_TYPE_HANDSHAKE,
    HANDSHAKE_TYPE_CERTIFICATE, HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
    HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS, HANDSHAKE_TYPE_FINISHED, HANDSHAKE_TYPE_KEY_UPDATE,
    HANDSHAKE_TYPE_NEW_SESSION_TICKET, MAX_TLS_CIPHERTEXT_LEN, MAX_TLS_PLAINTEXT_LEN,
    PLAINTEXT_READ_BUF_CAPACITY, TLS_MAX_RECORD_SIZE, TLS_RECORD_HEADER_SIZE,
};
use super::reality_aead::{AeadKey, decrypt_handshake_message};
use super::reality_auth::{derive_auth_key, encrypt_session_id, perform_ecdh};
use super::reality_certificate::MLDSA65_PUBLIC_KEY_LEN;
use super::reality_cipher_suite::CipherSuite;
use super::reality_client_verify::{
    extract_certificate_der, extract_certificate_verify_signature, extract_ed25519_public_key,
    verify_certificate_hmac, verify_certificate_mldsa65, verify_certificate_verify_signature,
};
use super::reality_io_state::RealityIoState;
use super::reality_reader_writer::{RealityReader, RealityWriter};
use super::reality_records::{RecordDecryptor, RecordEncryptor};
use super::reality_tls13_keys::{
    compute_finished_verify_data, derive_application_secrets, derive_handshake_keys,
    derive_traffic_keys,
};
use super::reality_tls13_messages::{construct_finished, write_record_header};
use super::reality_util::{
    GROUP_X25519MLKEM768, MLKEM768_CIPHERTEXT_LEN, extract_server_cipher_suite,
    extract_server_key_share, x25519,
};
use crate::allocate_vec;
use crate::fingerprint::{self, Fingerprint};
use crate::in_place::{self, InPlace};
use crate::slide_buffer::SlideBuffer;
use aws_lc_rs::kem;

// Matches the maximum handshake size accepted by Xray's REALITY implementation.
const MAX_HANDSHAKE_PLAINTEXT: usize = 4 * MAX_TLS_PLAINTEXT_LEN;

fn append_handshake_plaintext(accumulated: &mut Vec<u8>, plaintext: &[u8]) -> io::Result<usize> {
    let previous_len = accumulated.len();
    if previous_len.saturating_add(plaintext.len()) > MAX_HANDSHAKE_PLAINTEXT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "REALITY handshake exceeds maximum size",
        ));
    }
    accumulated.extend_from_slice(plaintext);
    Ok(previous_len)
}

/// Default protocol version sent in encrypted REALITY SessionId metadata.
pub const DEFAULT_CLIENT_VERSION: [u8; 3] = [26, 3, 27];

/// Configuration for REALITY client connections
#[derive(Clone)]
pub struct RealityClientConfig {
    /// Server's X25519 public key (32 bytes)
    pub public_key: [u8; 32],
    /// Short ID for authentication (8 bytes)
    pub short_id: [u8; 8],
    /// Server name for SNI
    pub server_name: String,
    /// Supported TLS 1.3 cipher suites (unused by browser-fingerprinted ClientHello;
    /// the fingerprint preset defines the offered cipher suite list)
    pub cipher_suites: Vec<CipherSuite>,
    /// Optional 1952-byte ML-DSA-65 public key for verifying the server certificate extension.
    pub mldsa65_verify: Option<Arc<[u8; MLDSA65_PUBLIC_KEY_LEN]>>,
    /// Client version bytes advertised in encrypted SessionId metadata.
    pub client_version: [u8; 3],
}

/// Handshake state machine for REALITY client
enum HandshakeState {
    /// ClientHello sent, waiting for ServerHello
    AwaitingServerHello {
        client_hello_bytes: Vec<u8>, // Full ClientHello handshake message (raw bytes for transcript)
        client_private_key: [u8; 32],
        auth_key: [u8; 32], // REALITY authentication key for HMAC verification
        /// ML-KEM-768 key offered in the X25519MLKEM768 share, if any.
        mlkem: Option<kem::DecapsulationKey>,
        /// Set when answering an ECH-splice upgrade instead of a ClientHello
        /// this connection wrote.
        in_place: Option<InPlace>,
    },
    /// ServerHello received, processing encrypted handshake messages
    ProcessingHandshake {
        client_handshake_traffic_secret: Vec<u8>,
        server_handshake_traffic_secret: Vec<u8>,
        master_secret: Vec<u8>,
        cipher_suite: CipherSuite,
        handshake_transcript_bytes: Vec<u8>, // Accumulated transcript for hash computation
        auth_key: [u8; 32],                  // REALITY authentication key for HMAC verification
        /// X25519 key of an in-place server. The application keys still need an exchange with it.
        peer_share: Option<[u8; 32]>,
        // State for handling multiple encrypted handshake records (separate mode)
        handshake_seq: u64,             // Sequence number for decrypting records
        accumulated_plaintext: Vec<u8>, // Accumulated plaintext across records
        messages_found: u8,
        parsed: usize,              // Number of handshake messages found so far
        certificate_verified: bool, // Whether Certificate HMAC was verified
        ed25519_public_key: Option<[u8; 32]>, // Public key from Certificate for CV verification
        cert_verify_offset: Option<usize>, // Offset of CertificateVerify in accumulated plaintext
    },
    /// Handshake complete, ready for application data
    Complete,
}

/// REALITY client-side connection implementing rustls-compatible API
pub struct RealityClientConnection {
    // Configuration
    config: RealityClientConfig,

    // Handshake state
    handshake_state: HandshakeState,

    // TLS 1.3 application traffic encryption (post-handshake)
    // Keys are cached as AeadKey to avoid per-record key setup overhead
    app_read_key: Option<AeadKey>,
    app_read_iv: Option<Vec<u8>>,
    app_write_key: Option<AeadKey>,
    app_write_iv: Option<Vec<u8>>,
    read_seq: u64,
    write_seq: u64,
    cipher_suite: Option<CipherSuite>,

    // Pre-allocated buffer for TLS read operations (reused across calls)
    tls_read_buffer: Box<[u8]>,

    // Buffers for I/O - using SlideBuffer for efficient zero-alloc operations
    ciphertext_read_buf: SlideBuffer, // Incoming encrypted TLS records
    ciphertext_write_buf: Vec<u8>,    // Outgoing encrypted TLS records
    plaintext_read_buf: SlideBuffer,  // Decrypted application data
    plaintext_write_buf: Vec<u8>,     // Application data to encrypt
    post_handshake_buf: Vec<u8>,      // Reassembly buffer for post-handshake 0x16 records

    // Connection state flags (mirrors rustls patterns)
    received_close_notify: bool,        // Peer sent close_notify alert
    fatal_error: Option<io::ErrorKind>, // Fatal error occurred, connection unusable
}

impl RealityClientConnection {
    fn empty(config: RealityClientConfig) -> Self {
        RealityClientConnection {
            config,
            handshake_state: HandshakeState::AwaitingServerHello {
                client_hello_bytes: Vec::new(),
                client_private_key: [0u8; 32],
                auth_key: [0u8; 32],
                mlkem: None,
                in_place: None,
            },
            app_read_key: None,
            app_read_iv: None,
            app_write_key: None,
            app_write_iv: None,
            read_seq: 0,
            write_seq: 0,
            cipher_suite: None,
            tls_read_buffer: allocate_vec(TLS_MAX_RECORD_SIZE).into_boxed_slice(),
            ciphertext_read_buf: SlideBuffer::new(CIPHERTEXT_READ_BUF_CAPACITY),
            ciphertext_write_buf: Vec::new(),
            plaintext_read_buf: SlideBuffer::new(PLAINTEXT_READ_BUF_CAPACITY),
            plaintext_write_buf: Vec::new(),
            post_handshake_buf: Vec::new(),
            received_close_notify: false,
            fatal_error: None,
        }
    }

    /// Create a new REALITY client connection and generate a Chrome ClientHello.
    ///
    /// Offers X25519MLKEM768 followed by X25519, the order current
    /// xtls/reality servers require.
    pub fn new(config: RealityClientConfig) -> io::Result<Self> {
        Self::with_hybrid(config, true)
    }

    /// Continues a handshake whose ClientHello, the splice `masked` record,
    /// is already on the wire. Feed the ServerHello that matched [`InPlace::matches`]
    /// and everything after it to [`Self::read_tls`].
    pub fn in_place(masked: &[u8], keys: InPlace) -> io::Result<Self> {
        if masked.len() < 5 + 39 || masked.len() < 5 + 39 + masked[5 + 38] as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ClientHello too short",
            ));
        }
        let mut conn = Self::empty(RealityClientConfig {
            public_key: [9; 32],
            short_id: [0; 8],
            server_name: String::new(),
            cipher_suites: Vec::new(),
            mldsa65_verify: None,
            client_version: DEFAULT_CLIENT_VERSION,
        });
        conn.handshake_state = HandshakeState::AwaitingServerHello {
            client_hello_bytes: masked[5..].to_vec(),
            client_private_key: [0; 32],
            auth_key: keys.auth,
            mlkem: None,
            in_place: Some(keys),
        };
        Ok(conn)
    }

    /// Like [`Self::new`], emitting the default Chrome ClientHello.
    /// `hybrid: false` offers X25519 only, for servers older than the
    /// X25519MLKEM768 key share.
    pub fn with_hybrid(config: RealityClientConfig, hybrid: bool) -> io::Result<Self> {
        Self::with_fingerprint(config, hybrid, Fingerprint::default())
    }

    /// Like [`Self::with_hybrid`], with an explicit browser [`Fingerprint`].
    pub fn with_fingerprint(
        config: RealityClientConfig,
        hybrid: bool,
        fingerprint: Fingerprint,
    ) -> io::Result<Self> {
        Self::with_ech_payload(config, hybrid, fingerprint, None)
    }

    /// Like [`Self::with_fingerprint`], with a given size of the GREASE ECH payload.
    pub fn with_ech_payload(
        config: RealityClientConfig,
        hybrid: bool,
        fingerprint: Fingerprint,
        ech_payload: Option<usize>,
    ) -> io::Result<Self> {
        let mut conn = Self::empty(config);
        conn.generate_client_hello(hybrid, fingerprint, ech_payload)?;
        Ok(conn)
    }

    /// Generate and buffer ClientHello
    fn generate_client_hello(
        &mut self,
        hybrid: bool,
        fingerprint: Fingerprint,
        ech_payload: Option<usize>,
    ) -> io::Result<()> {
        let mut rng = rand::rng();

        let mut our_private_bytes = [0u8; 32];
        rng.fill_bytes(&mut our_private_bytes);

        let our_private_key =
            agreement::PrivateKey::from_private_key(&agreement::X25519, &our_private_bytes)
                .map_err(|_| io::Error::other("Failed to create X25519 key"))?;
        let our_public_key_bytes = our_private_key
            .compute_public_key()
            .map_err(|_| io::Error::other("Failed to compute public key"))?;

        let mut client_random = [0u8; 32];
        rng.fill_bytes(&mut client_random);

        // Perform ECDH with server's public key to derive auth key
        let shared_secret = perform_ecdh(&our_private_bytes, &self.config.public_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        // Use slice directly from client_random to avoid copying
        let auth_key = derive_auth_key(&shared_secret, &client_random[0..20], b"REALITY")
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        // Create session ID with REALITY metadata
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| io::Error::other("System time error"))?
            .as_secs();

        let mut session_id_plaintext = [0u8; 16];
        session_id_plaintext[0] = self.config.client_version[0]; // Protocol version major
        session_id_plaintext[1] = self.config.client_version[1]; // Protocol version minor
        session_id_plaintext[2] = self.config.client_version[2]; // Protocol version patch
        session_id_plaintext[3] = 0; // Padding byte
        // Timestamp (4 bytes as uint32, in seconds)
        session_id_plaintext[4..8].copy_from_slice(&(timestamp as u32).to_be_bytes());
        // Short ID (8 bytes)
        session_id_plaintext[8..16].copy_from_slice(&self.config.short_id);

        // Create a 32-byte SessionId (16 bytes plaintext + 16 bytes zeros for padding)
        let mut session_id_for_hello = [0u8; 32];
        session_id_for_hello[0..16].copy_from_slice(&session_id_plaintext);

        let mlkem = hybrid
            .then(|| kem::DecapsulationKey::generate(&kem::ML_KEM_768))
            .transpose()
            .map_err(|_| io::Error::other("Failed to create ML-KEM key"))?;
        let mlkem_public = mlkem
            .as_ref()
            .map(|key| key.encapsulation_key()?.key_bytes())
            .transpose()
            .map_err(|_| io::Error::other("Failed to encode ML-KEM key"))?;
        let mlkem_public = mlkem_public.as_ref().map(|key| key.as_ref());
        let mut client_hello = fingerprint::client_hello(
            fingerprint,
            &client_random,
            &session_id_for_hello,
            our_public_key_bytes.as_ref(),
            &self.config.server_name,
            mlkem_public,
            ech_payload,
        )?;

        // Now encrypt the SessionId using the ClientHello with zeroed SessionId as AAD
        // Use slice directly from client_random to avoid copying
        let nonce = &client_random[20..32];

        // Zero out the SessionId in ClientHello to create AAD (matches what server will use)
        // SessionId is at offset 39 in ClientHello handshake
        client_hello[39..71].fill(0);

        let encrypted_session_id =
            encrypt_session_id(&session_id_plaintext, &auth_key, nonce, &client_hello)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        // Restore the encrypted SessionId before writing or storing ClientHello.
        // REALITY transcripts use the wire ClientHello, not the zeroed AAD form.
        client_hello[39..71].copy_from_slice(&encrypted_session_id);

        let mut record = write_record_header(CONTENT_TYPE_HANDSHAKE, client_hello.len() as u16);
        // Browsers send the first record as TLS 1.0.
        record[2] = 1;
        record.extend_from_slice(&client_hello);
        self.ciphertext_write_buf.extend_from_slice(&record);

        // Store the wire ClientHello bytes for transcript hashing after ServerHello.
        // At this point client_hello contains the encrypted SessionId.
        self.handshake_state = HandshakeState::AwaitingServerHello {
            client_hello_bytes: client_hello, // Save the actual ClientHello bytes
            client_private_key: our_private_bytes,
            auth_key, // Save auth_key for HMAC certificate verification
            mlkem,
            in_place: None,
        };

        Ok(())
    }

    /// Read TLS messages from the provided reader into internal buffer
    ///
    /// Uses pre-allocated buffer to avoid allocation on every call.
    pub fn read_tls(&mut self, rd: &mut dyn Read) -> io::Result<usize> {
        if self.ciphertext_read_buf.remaining_capacity() < TLS_MAX_RECORD_SIZE {
            self.ciphertext_read_buf.compact();
        }
        let avail = self.ciphertext_read_buf.remaining_capacity();
        if avail == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS ciphertext buffer full",
            ));
        }

        let to_read = self.tls_read_buffer.len().min(avail);
        let n = rd.read(&mut self.tls_read_buffer[..to_read])?;
        if n > 0 {
            self.ciphertext_read_buf
                .extend_from_slice(&self.tls_read_buffer[..n]);
        }
        Ok(n)
    }

    /// Process buffered packets and advance state machine
    ///
    /// Like rustls, this loops until no more progress can be made, ensuring
    /// that piggybacked application data is processed in the same call.
    pub fn process_new_packets(&mut self) -> io::Result<RealityIoState> {
        if let Some(error_kind) = self.fatal_error {
            return Err(io::Error::new(error_kind, "connection previously failed"));
        }

        // RFC 8446: don't process data after close_notify
        if self.received_close_notify {
            return Ok(RealityIoState::new(self.plaintext_read_buf.len()));
        }

        let result = self.process_new_packets_inner();

        if let Err(ref e) = result {
            match e.kind() {
                io::ErrorKind::InvalidData
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::ConnectionAborted => {
                    self.fatal_error = Some(e.kind());
                }
                _ => {}
            }
        }

        result
    }

    /// Inner implementation of process_new_packets
    fn process_new_packets_inner(&mut self) -> io::Result<RealityIoState> {
        loop {
            match &self.handshake_state {
                HandshakeState::AwaitingServerHello { .. } => {
                    if !self.process_server_hello()? {
                        break;
                    }
                }
                HandshakeState::ProcessingHandshake { .. } => {
                    if !self.process_encrypted_handshake()? {
                        break;
                    }
                }
                HandshakeState::Complete => {
                    self.process_application_data()?;
                    break;
                }
            }
        }

        Ok(RealityIoState::new(self.plaintext_read_buf.len()))
    }

    /// Process ServerHello
    /// Returns true if a complete record was processed, false if more data needed
    #[inline]
    fn process_server_hello(&mut self) -> io::Result<bool> {
        let HandshakeState::AwaitingServerHello {
            client_hello_bytes,
            client_private_key,
            auth_key,
            mlkem,
            in_place,
        } = &self.handshake_state
        else {
            unreachable!()
        };

        if self.ciphertext_read_buf.len() < TLS_RECORD_HEADER_SIZE {
            return Ok(false);
        }
        if self.ciphertext_read_buf[0] != CONTENT_TYPE_HANDSHAKE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "expected handshake ServerHello record, got 0x{:02x}",
                    self.ciphertext_read_buf[0]
                ),
            ));
        }

        let record_len = self
            .ciphertext_read_buf
            .get_u16_be(3)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Buffer too short"))?
            as usize;
        if record_len > MAX_TLS_CIPHERTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ServerHello record length {record_len} exceeds maximum (record_overflow)"),
            ));
        }

        let total_record_len = TLS_RECORD_HEADER_SIZE + record_len;
        if self.ciphertext_read_buf.len() < total_record_len {
            return Ok(false);
        }

        // Clone fields before consuming buffer
        let client_hello_bytes = client_hello_bytes.clone();

        let record: Vec<u8> = self.ciphertext_read_buf[..total_record_len].to_vec();
        self.ciphertext_read_buf.consume(total_record_len);
        let server_hello = &record[TLS_RECORD_HEADER_SIZE..]; // Skip TLS record header (includes handshake header)

        let cipher_suite_id = extract_server_cipher_suite(&record)?;
        let cipher_suite = CipherSuite::from_id(cipher_suite_id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Server selected unsupported cipher suite: 0x{:04x}",
                    cipher_suite_id
                ),
            )
        })?;

        // Compute transcript hash using negotiated cipher suite's algorithm
        let mut full_transcript = digest::Context::new(cipher_suite.digest_algorithm());

        full_transcript.update(&client_hello_bytes); // Use actual ClientHello bytes, not hash!
        full_transcript.update(server_hello); // ServerHello already includes handshake header
        let server_hello_hash = full_transcript.finish();
        let server_hello_hash_vec: Vec<u8> = server_hello_hash.as_ref().to_vec();

        let client_hello_hash_vec: Vec<u8> = {
            let mut ctx = digest::Context::new(cipher_suite.digest_algorithm());
            ctx.update(&client_hello_bytes);
            ctx.finish().as_ref().to_vec()
        };

        // RFC 8446 key exchange. The hybrid secret is the ML-KEM secret
        // followed by the X25519 secret (draft-ietf-tls-ecdhe-mlkem).
        let (group, share) = extract_server_key_share(&record)?;
        let mut tls_shared_secret = Vec::with_capacity(64);
        let mut peer_share = None;
        if let Some(keys) = in_place {
            // The masked ClientHello is already on the wire. Only its
            // session ID and the upgrade tag bind this ServerHello to it.
            let session_id = &client_hello_bytes[39..39 + client_hello_bytes[38] as usize];
            let echoed = server_hello
                .get(39..39 + session_id.len())
                .is_some_and(|id| server_hello[38] as usize == id.len() && id == session_id);
            if !keys.matches(&record) || !echoed {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not an in-place REALITY ServerHello",
                ));
            }
            // The ML-KEM part of a hybrid share is filler.
            peer_share = Some(share[share.len() - 32..].try_into().unwrap());
            tls_shared_secret = keys.secret(cipher_suite.hash_len())?;
        }
        let peer_public_key = if in_place.is_some() {
            &[][..]
        } else if group == GROUP_X25519MLKEM768 {
            let key = mlkem.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Server selected a key share that was not offered",
                )
            })?;
            let (ciphertext, peer) = share.split_at(MLKEM768_CIPHERTEXT_LEN);
            let secret = key
                .decapsulate(ciphertext.into())
                .map_err(|_| io::Error::other("ML-KEM decapsulation failed"))?;
            tls_shared_secret.extend_from_slice(secret.as_ref());
            peer
        } else {
            share
        };
        if in_place.is_none() {
            tls_shared_secret.extend_from_slice(&x25519(client_private_key, peer_public_key)?);
        }

        let hs_keys = derive_handshake_keys(
            cipher_suite,
            &tls_shared_secret,
            &client_hello_hash_vec,
            &server_hello_hash_vec,
        )?;

        // Use actual bytes (not hashes) for transcript
        let mut transcript_bytes = Vec::new();
        transcript_bytes.extend_from_slice(&client_hello_bytes);
        transcript_bytes.extend_from_slice(server_hello);

        self.handshake_state = HandshakeState::ProcessingHandshake {
            client_handshake_traffic_secret: hs_keys.client_handshake_traffic_secret.clone(),
            server_handshake_traffic_secret: hs_keys.server_handshake_traffic_secret.clone(),
            master_secret: hs_keys.master_secret.clone(),
            cipher_suite,
            handshake_transcript_bytes: transcript_bytes,
            auth_key: *auth_key, // Pass auth_key for certificate HMAC verification
            peer_share,
            // Initialize state for handling multiple encrypted handshake records
            handshake_seq: 0,
            accumulated_plaintext: Vec::new(),
            messages_found: 0,
            parsed: 0,
            certificate_verified: false,
            ed25519_public_key: None,
            cert_verify_offset: None,
        };

        Ok(true)
    }

    /// Process encrypted handshake messages (EncryptedExtensions, Certificate, CertificateVerify, Finished)
    /// Handles both combined (1 record) and separate (multiple records) modes.
    /// Returns true if a complete record was processed, false if more data needed
    #[inline]
    fn process_encrypted_handshake(&mut self) -> io::Result<bool> {
        let HandshakeState::ProcessingHandshake {
            client_handshake_traffic_secret,
            server_handshake_traffic_secret,
            master_secret,
            cipher_suite,
            handshake_transcript_bytes,
            auth_key,
            peer_share,
            handshake_seq,
            accumulated_plaintext,
            messages_found,
            parsed,
            certificate_verified,
            ed25519_public_key,
            cert_verify_offset,
        } = &self.handshake_state
        else {
            unreachable!()
        };

        let (server_hs_key, server_hs_iv) =
            derive_traffic_keys(server_handshake_traffic_secret, *cipher_suite)?;

        if self.ciphertext_read_buf.len() < TLS_RECORD_HEADER_SIZE {
            return Ok(false);
        }

        let record_type = self.ciphertext_read_buf[0];
        let record_len = self
            .ciphertext_read_buf
            .get_u16_be(3)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Buffer too short"))?
            as usize;
        if record_len > MAX_TLS_CIPHERTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "TLS handshake record length {record_len} exceeds maximum (record_overflow)"
                ),
            ));
        }

        let total_record_len = TLS_RECORD_HEADER_SIZE + record_len;
        if self.ciphertext_read_buf.len() < total_record_len {
            return Ok(false);
        }

        // Skip ChangeCipherSpec (dummy in TLS 1.3)
        if record_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
            self.ciphertext_read_buf.consume(total_record_len);
            return Ok(true);
        }

        if record_type != CONTENT_TYPE_APPLICATION_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Expected Application Data record, got 0x{:02x}",
                    record_type
                ),
            ));
        }

        // NOW we're committed to processing - clone/copy fields we need to modify
        let client_hs_secret = client_handshake_traffic_secret.clone();
        let server_hs_secret = server_handshake_traffic_secret.clone();
        let master_secret = master_secret.clone();
        let transcript_bytes = handshake_transcript_bytes.clone();
        let mut accumulated_plaintext = accumulated_plaintext.clone();
        let cipher_suite = *cipher_suite;
        let auth_key = *auth_key;
        let peer_share = *peer_share;
        let mut handshake_seq = *handshake_seq;
        let mut messages_found = *messages_found;
        let mut certificate_verified = *certificate_verified;
        let mut ed25519_public_key = *ed25519_public_key;
        let mut cert_verify_offset = *cert_verify_offset;

        // Copy and extract the encrypted handshake record
        let ciphertext: Vec<u8> =
            self.ciphertext_read_buf[TLS_RECORD_HEADER_SIZE..total_record_len].to_vec();
        self.ciphertext_read_buf.consume(total_record_len);

        // Decrypt using current sequence number
        let plaintext = decrypt_handshake_message(
            cipher_suite,
            &server_hs_key,
            &server_hs_iv,
            handshake_seq,
            &ciphertext,
            record_len as u16,
        )?;

        handshake_seq += 1;

        append_handshake_plaintext(&mut accumulated_plaintext, &plaintext)?;
        if accumulated_plaintext.len() > 128 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized REALITY handshake",
            ));
        }
        // A handshake message may span records. Resume at its header.
        let mut offset = *parsed;
        while offset < accumulated_plaintext.len() && messages_found < 4 {
            // Each handshake message has: type (1 byte) + length (3 bytes) + data
            if offset + 4 > accumulated_plaintext.len() {
                break; // Incomplete message header, need more data
            }

            let msg_type = accumulated_plaintext[offset];
            let msg_len = u32::from_be_bytes([
                0,
                accumulated_plaintext[offset + 1],
                accumulated_plaintext[offset + 2],
                accumulated_plaintext[offset + 3],
            ]) as usize;

            if offset + 4 + msg_len > accumulated_plaintext.len() {
                break; // Incomplete message body, need more data
            }

            let sequence = [
                HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS,
                HANDSHAKE_TYPE_CERTIFICATE,
                HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
                HANDSHAKE_TYPE_FINISHED,
            ];
            if msg_type != sequence[messages_found as usize] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected handshake message",
                ));
            }
            if msg_type == HANDSHAKE_TYPE_FINISHED {
                use subtle::ConstantTimeEq;
                let mut hash = digest::Context::new(cipher_suite.digest_algorithm());
                hash.update(&transcript_bytes);
                hash.update(&accumulated_plaintext[..offset]);
                let expected = compute_finished_verify_data(
                    cipher_suite,
                    &server_hs_secret,
                    hash.finish().as_ref(),
                )?;
                if !bool::from(expected.ct_eq(&accumulated_plaintext[offset + 4..]))
                    || expected.len() != msg_len
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "invalid server Finished",
                    ));
                }
            }
            // Verify HMAC signature (and optional ML-DSA-65 extension) when we encounter Certificate
            if msg_type == HANDSHAKE_TYPE_CERTIFICATE {
                let cert_der =
                    extract_certificate_der(&accumulated_plaintext[offset..offset + 4 + msg_len])?;
                verify_certificate_hmac(cert_der, &auth_key)?;
                let pubkey = extract_ed25519_public_key(cert_der)?;
                if let Some(verify_key) = self.config.mldsa65_verify.as_deref() {
                    verify_certificate_mldsa65(
                        cert_der,
                        &auth_key,
                        &pubkey,
                        &transcript_bytes,
                        verify_key,
                    )?;
                }
                ed25519_public_key = Some(pubkey);
                certificate_verified = true;
            }

            // Record CertificateVerify offset for later verification
            if msg_type == HANDSHAKE_TYPE_CERTIFICATE_VERIFY {
                cert_verify_offset = Some(offset);
            }

            messages_found += 1;
            offset += 4 + msg_len;
        }

        if messages_found < 4 {
            self.handshake_state = HandshakeState::ProcessingHandshake {
                client_handshake_traffic_secret: client_hs_secret,
                server_handshake_traffic_secret: server_hs_secret,
                master_secret,
                cipher_suite,
                handshake_transcript_bytes: transcript_bytes,
                auth_key,
                peer_share,
                handshake_seq,
                accumulated_plaintext,
                messages_found,
                parsed: offset,
                certificate_verified,
                ed25519_public_key,
                cert_verify_offset,
            };
            return Ok(true); // Processed a record, but need more
        }

        // Ensure the Certificate message was present and HMAC verified
        if !certificate_verified {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY handshake failed: Certificate message not received or not verified",
            ));
        }

        // Verify CertificateVerify signature
        let mut cert_verify_verified = false;
        if let (Some(public_key), Some(cv_offset)) = (ed25519_public_key, cert_verify_offset) {
            // Transcript up to (not including) CertificateVerify
            let mut cv_transcript = digest::Context::new(cipher_suite.digest_algorithm());
            cv_transcript.update(&transcript_bytes);
            cv_transcript.update(&accumulated_plaintext[..cv_offset]);
            let cv_transcript_hash = cv_transcript.finish();

            let cv_msg_len = u32::from_be_bytes([
                0,
                accumulated_plaintext[cv_offset + 1],
                accumulated_plaintext[cv_offset + 2],
                accumulated_plaintext[cv_offset + 3],
            ]) as usize;
            let cv_message = &accumulated_plaintext[cv_offset..cv_offset + 4 + cv_msg_len];
            let signature = extract_certificate_verify_signature(cv_message)?;

            verify_certificate_verify_signature(
                &public_key,
                &signature,
                cv_transcript_hash.as_ref(),
            )?;
            cert_verify_verified = true;
        }

        if !cert_verify_verified {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY handshake failed: CertificateVerify not verified",
            ));
        }

        let mut handshake_transcript = digest::Context::new(cipher_suite.digest_algorithm());
        handshake_transcript.update(&transcript_bytes);
        handshake_transcript.update(&accumulated_plaintext);

        let handshake_hash = handshake_transcript.finish();
        let handshake_hash_vec: Vec<u8> = handshake_hash.as_ref().to_vec();

        let client_verify_data =
            compute_finished_verify_data(cipher_suite, &client_hs_secret, &handshake_hash_vec)?;

        let client_finished = construct_finished(&client_verify_data)?;

        let (client_hs_key, client_hs_iv) = derive_traffic_keys(&client_hs_secret, cipher_suite)?;

        // TLS 1.3 middlebox compatibility mode (RFC 8446 Appendix D.4):
        // emit dummy ChangeCipherSpec before encrypted Client Finished.
        self.ciphertext_write_buf
            .extend_from_slice(&write_record_header(CONTENT_TYPE_CHANGE_CIPHER_SPEC, 1));
        self.ciphertext_write_buf.push(0x01);

        let mut client_hs_seq = 0u64;
        let hs_aead_key = AeadKey::new(cipher_suite, &client_hs_key)?;
        {
            let mut encryptor =
                RecordEncryptor::new(&hs_aead_key, &client_hs_iv, &mut client_hs_seq);
            encryptor.encrypt_handshake(&client_finished, &mut self.ciphertext_write_buf)?;
        }

        let (mut client_app_secret, mut server_app_secret) =
            derive_application_secrets(cipher_suite, &master_secret, &handshake_hash_vec)?;
        if let Some(peer) = peer_share {
            let (key, iv) = derive_traffic_keys(&client_app_secret, cipher_suite)?;
            let exchange = in_place::offer(
                &peer,
                &AeadKey::new(cipher_suite, &key)?,
                &iv,
                &mut self.ciphertext_write_buf,
            )?;
            for secret in [&mut client_app_secret, &mut server_app_secret] {
                *secret = in_place::renew(cipher_suite, secret, &exchange);
            }
        }

        let (client_app_key_bytes, client_app_iv) =
            derive_traffic_keys(&client_app_secret, cipher_suite)?;
        let (server_app_key_bytes, server_app_iv) =
            derive_traffic_keys(&server_app_secret, cipher_suite)?;

        // Cache AeadKey objects to avoid per-record key setup
        let client_app_key = AeadKey::new(cipher_suite, &client_app_key_bytes)?;
        let server_app_key = AeadKey::new(cipher_suite, &server_app_key_bytes)?;

        self.app_read_key = Some(server_app_key);
        self.app_read_iv = Some(server_app_iv);
        self.app_write_key = Some(client_app_key);
        self.app_write_iv = Some(client_app_iv);
        self.read_seq = 0;
        self.write_seq = 0;
        self.cipher_suite = Some(cipher_suite);
        self.handshake_state = HandshakeState::Complete;

        Ok(true)
    }

    /// Decrypt application data using TLS 1.3 keys
    /// Processes all complete TLS records in the buffer
    #[inline]
    fn process_application_data(&mut self) -> io::Result<()> {
        let (app_read_key, app_read_iv) = match (&self.app_read_key, &self.app_read_iv) {
            (Some(key), Some(iv)) => (key, iv),
            _ => return Err(io::Error::other("missing application read keys")),
        };

        while self.ciphertext_read_buf.len() >= TLS_RECORD_HEADER_SIZE {
            let outer_type = self.ciphertext_read_buf[0];
            let record_len = self
                .ciphertext_read_buf
                .get_u16_be(3)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Buffer too short"))?
                as usize;
            if record_len > MAX_TLS_CIPHERTEXT_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TLS record length {record_len} exceeds maximum (record_overflow)"),
                ));
            }

            let total_record_len = TLS_RECORD_HEADER_SIZE + record_len;
            if self.ciphertext_read_buf.len() < total_record_len {
                break;
            }
            if outer_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                if record_len != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid post-handshake CCS record",
                    ));
                }
                self.ciphertext_read_buf.consume(total_record_len);
                continue;
            }
            if outer_type != CONTENT_TYPE_APPLICATION_DATA {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected outer TLS record type: 0x{outer_type:02x}"),
                ));
            }

            // Decrypt in-place: get mutable slice of ciphertext, decrypt, copy plaintext out
            let ciphertext_slice = self
                .ciphertext_read_buf
                .slice_mut(TLS_RECORD_HEADER_SIZE..total_record_len);
            let mut decryptor = RecordDecryptor::new(app_read_key, app_read_iv, &mut self.read_seq);
            let (content_type, plaintext) =
                decryptor.decrypt_record_in_place(ciphertext_slice, record_len as u16)?;

            match content_type {
                CONTENT_TYPE_APPLICATION_DATA => {
                    if !self.post_handshake_buf.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "interleaved application data during post-handshake message",
                        ));
                    }
                    // Compact plaintext buffer if needed before extending
                    self.plaintext_read_buf.maybe_compact(4096);
                    self.plaintext_read_buf.extend_from_slice_growing(plaintext);
                }
                CONTENT_TYPE_HANDSHAKE => {
                    Self::consume_post_handshake_record(&mut self.post_handshake_buf, plaintext)?;
                }
                CONTENT_TYPE_ALERT => {
                    if plaintext.len() < 2 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated TLS alert record",
                        ));
                    }
                    let alert_level = plaintext[0];
                    let alert_desc = plaintext[1];

                    if alert_desc == ALERT_DESC_CLOSE_NOTIFY {
                        self.received_close_notify = true;
                        self.ciphertext_read_buf.consume(total_record_len);
                        // Per RFC 8446: "Any data received after a closure alert
                        // has been received MUST be ignored."
                        return Ok(());
                    } else if alert_level != ALERT_LEVEL_WARNING {
                        // Fatal alert - connection must be terminated
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("received fatal alert: {}", alert_desc),
                        ));
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "unexpected post-handshake content type: 0x{:02x}",
                            content_type
                        ),
                    ));
                }
            }

            // Consume the processed record from the buffer (after plaintext borrow ends)
            self.ciphertext_read_buf.consume(total_record_len);
        }

        Ok(())
    }

    fn consume_post_handshake_record(buf: &mut Vec<u8>, plaintext: &[u8]) -> io::Result<()> {
        if plaintext.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty post-handshake handshake record",
            ));
        }
        if buf.len().saturating_add(plaintext.len()) > MAX_HANDSHAKE_PLAINTEXT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "post-handshake message exceeds maximum size",
            ));
        }
        buf.extend_from_slice(plaintext);

        while buf.len() >= 4 {
            let msg_type = buf[0];
            let msg_len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
            match msg_type {
                HANDSHAKE_TYPE_NEW_SESSION_TICKET => {
                    if 4 + msg_len > MAX_HANDSHAKE_PLAINTEXT {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "NewSessionTicket exceeds maximum size",
                        ));
                    }
                    if buf.len() < 4 + msg_len {
                        break;
                    }
                    // REALITY does not resume tickets; drain ignored NewSessionTicket messages.
                    buf.drain(..4 + msg_len);
                }
                HANDSHAKE_TYPE_KEY_UPDATE => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported post-handshake KeyUpdate",
                    ));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "unexpected post-handshake handshake type: 0x{:02x}",
                            msg_type
                        ),
                    ));
                }
            }
        }

        if !buf.is_empty() && buf.len() < 4 && buf[0] != HANDSHAKE_TYPE_NEW_SESSION_TICKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected post-handshake handshake type: 0x{:02x}", buf[0]),
            ));
        }
        Ok(())
    }

    /// Get a reader for accessing decrypted plaintext
    pub fn reader(&mut self) -> RealityReader<'_> {
        // SlideBuffer handles compaction internally via maybe_compact()
        // Compact before returning reader if we've consumed significant data
        self.plaintext_read_buf.maybe_compact(4096);
        RealityReader::new(&mut self.plaintext_read_buf, self.received_close_notify)
    }

    /// Get a writer for buffering plaintext to be encrypted
    pub fn writer(&mut self) -> RealityWriter<'_> {
        RealityWriter::new(
            &mut self.plaintext_write_buf,
            self.ciphertext_write_buf.len(),
        )
    }

    /// Write buffered TLS messages to the provided writer
    ///
    /// Large plaintext is automatically fragmented into multiple TLS records
    /// to comply with the TLS 1.3 record size limit.
    pub fn write_tls(&mut self, wr: &mut dyn Write) -> io::Result<usize> {
        // If handshake not complete, just write buffered handshake data
        if !matches!(self.handshake_state, HandshakeState::Complete) {
            let n = wr.write(&self.ciphertext_write_buf)?;
            self.ciphertext_write_buf.drain(..n);
            return Ok(n);
        }

        // Encrypt any pending plaintext (with automatic fragmentation for large data)
        if !self.plaintext_write_buf.is_empty() {
            let (app_write_key, app_write_iv) = match (&self.app_write_key, &self.app_write_iv) {
                (Some(key), Some(iv)) => (key, iv),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Application keys not available",
                    ));
                }
            };

            let mut encryptor =
                RecordEncryptor::new(app_write_key, app_write_iv, &mut self.write_seq);
            encryptor.encrypt_app_data(
                &mut self.plaintext_write_buf,
                &mut self.ciphertext_write_buf,
            )?;
        }

        let n = wr.write(&self.ciphertext_write_buf)?;
        self.ciphertext_write_buf.drain(..n);
        Ok(n)
    }

    /// Check if the connection wants to write data
    pub fn wants_write(&self) -> bool {
        !self.ciphertext_write_buf.is_empty()
            || (!self.is_handshaking() && !self.plaintext_write_buf.is_empty())
    }

    /// Check if handshake is still in progress
    pub fn is_handshaking(&self) -> bool {
        !matches!(self.handshake_state, HandshakeState::Complete)
    }

    /// Check if the connection wants to read more TLS data
    ///
    /// Returns true if we need more data to make progress (handshake or decryption).
    /// This mirrors rustls::Connection::wants_read().
    pub fn wants_read(&self) -> bool {
        // Don't read more after receiving close_notify (RFC 8446)
        if self.received_close_notify {
            return false;
        }

        // Don't read more if we're in a fatal error state
        if self.fatal_error.is_some() {
            return false;
        }

        // During handshake, we always want to read
        if self.is_handshaking() {
            return true;
        }

        // After handshake, we want to read if:
        // 1. Plaintext buffer is empty (need more application data), OR
        // 2. Ciphertext buffer has incomplete records that need more data
        //
        // Note: If plaintext buffer has data, the caller should consume it first.
        // If ciphertext buffer has complete records, process_new_packets should be called.
        self.plaintext_read_buf.is_empty()
    }

    /// Queue a close notification alert
    pub fn send_close_notify(&mut self) {
        // In TLS 1.3, alerts must be encrypted like application data
        if !matches!(self.handshake_state, HandshakeState::Complete) {
            return;
        }

        // Get application keys
        let (app_write_key, app_write_iv) = match (&self.app_write_key, &self.app_write_iv) {
            (Some(key), Some(iv)) => (key, iv),
            _ => {
                return;
            }
        };

        // Encrypt close_notify alert using RecordEncryptor
        let mut encryptor = RecordEncryptor::new(app_write_key, app_write_iv, &mut self.write_seq);
        let _ = encryptor.encrypt_close_notify(&mut self.ciphertext_write_buf);
    }

    #[cfg(test)]
    pub(crate) fn queue_handshake_for_test(&mut self, data: &[u8]) -> io::Result<()> {
        let (app_write_key, app_write_iv) = match (&self.app_write_key, &self.app_write_iv) {
            (Some(key), Some(iv)) => (key, iv),
            _ => return Err(io::Error::other("missing application write keys")),
        };
        let mut encryptor = RecordEncryptor::new(app_write_key, app_write_iv, &mut self.write_seq);
        encryptor.encrypt_handshake(data, &mut self.ciphertext_write_buf)
    }
}
