// SPDX-License-Identifier: MIT
// Adapted from cfal/shoes 0.3.2, Copyright (c) 2021-2023 Alex Lau. See ../LICENSE.
use super::reality_cipher_suite::CipherSuite;
use crate::buf_reader::BufReader;
pub fn extract_client_random(client_hello: &[u8]) -> Result<[u8; 32], std::io::Error> {
    const TLS_HEADER_LEN: usize = 5;
    const HANDSHAKE_HEADER_LEN: usize = 4; // type(1) + length(3)
    const PROTOCOL_VERSION_LEN: usize = 2;
    const RANDOM_OFFSET: usize = TLS_HEADER_LEN + HANDSHAKE_HEADER_LEN + PROTOCOL_VERSION_LEN;

    if client_hello.len() < RANDOM_OFFSET + 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ClientHello too short to extract random",
        ));
    }

    let mut random = [0u8; 32];
    random.copy_from_slice(&client_hello[RANDOM_OFFSET..RANDOM_OFFSET + 32]);
    Ok(random)
}

/// Extracts SessionId slice from ClientHello without allocation
///
/// SessionId comes after ClientRandom and has a 1-byte length prefix.
/// Returns a slice pointing into the original buffer.
pub fn extract_session_id_slice(client_hello: &[u8]) -> Result<&[u8], std::io::Error> {
    const TLS_HEADER_LEN: usize = 5;
    const HANDSHAKE_HEADER_LEN: usize = 4;
    const PROTOCOL_VERSION_LEN: usize = 2;
    const RANDOM_LEN: usize = 32;
    const SESSION_ID_LEN_OFFSET: usize =
        TLS_HEADER_LEN + HANDSHAKE_HEADER_LEN + PROTOCOL_VERSION_LEN + RANDOM_LEN;

    if client_hello.len() < SESSION_ID_LEN_OFFSET + 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ClientHello too short to extract session ID",
        ));
    }

    let session_id_len = client_hello[SESSION_ID_LEN_OFFSET] as usize;

    if client_hello.len() < SESSION_ID_LEN_OFFSET + 1 + session_id_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ClientHello session ID extends past end",
        ));
    }

    Ok(&client_hello[SESSION_ID_LEN_OFFSET + 1..SESSION_ID_LEN_OFFSET + 1 + session_id_len])
}

/// Extract the cipher suite selected by the server from ServerHello message
///
/// This parses the TLS 1.3 ServerHello to find the cipher suite.
/// ServerHello contains a single cipher suite (the server's choice).
pub fn extract_server_cipher_suite(server_hello: &[u8]) -> Result<u16, std::io::Error> {
    const TLS_HEADER_LEN: usize = 5;

    if server_hello.len() < TLS_HEADER_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ServerHello too short",
        ));
    }

    let mut reader = BufReader::new(&server_hello[TLS_HEADER_LEN..]);

    // Parse handshake header
    let _handshake_type = reader.read_u8()?;
    let _handshake_len = reader.read_u24_be()?;
    let _protocol_version = reader.read_u16_be()?;

    // Skip random (32 bytes)
    reader.skip(32)?;

    // Read session ID (ServerHello can echo it back)
    let session_id_len = reader.read_u8()? as usize;
    reader.skip(session_id_len)?;

    // Read cipher suite (single 2-byte value in ServerHello)
    let cipher_suite = reader.read_u16_be()?;

    Ok(cipher_suite)
}

/// Extracts cipher suites offered by client from ClientHello
///
/// Returns a Vec of cipher suite IDs in the order they appear in the ClientHello.
pub fn extract_client_cipher_suites(client_hello: &[u8]) -> Result<Vec<u16>, std::io::Error> {
    const TLS_HEADER_LEN: usize = 5;

    if client_hello.len() < TLS_HEADER_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ClientHello too short",
        ));
    }

    let mut reader = BufReader::new(&client_hello[TLS_HEADER_LEN..]);

    // Parse handshake header
    let _handshake_type = reader.read_u8()?;
    let _handshake_len = reader.read_u24_be()?;
    let _protocol_version = reader.read_u16_be()?;

    // Skip random (32 bytes)
    reader.skip(32)?;

    // Skip session ID
    let session_id_len = reader.read_u8()? as usize;
    reader.skip(session_id_len)?;

    // Read cipher suites
    let cipher_suites_len = reader.read_u16_be()? as usize;
    if !cipher_suites_len.is_multiple_of(2) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid cipher suites length (not even)",
        ));
    }

    let cipher_suites_data = reader.read_slice(cipher_suites_len)?;
    let mut cipher_suites = Vec::with_capacity(cipher_suites_len / 2);

    for chunk in cipher_suites_data.chunks(2) {
        let suite = u16::from_be_bytes([chunk[0], chunk[1]]);
        cipher_suites.push(suite);
    }

    Ok(cipher_suites)
}

pub fn negotiate_cipher_suite(
    server_preferences: &[CipherSuite],
    client_cipher_suite_ids: &[u16],
) -> Option<CipherSuite> {
    for server_suite in server_preferences {
        if client_cipher_suite_ids.contains(&server_suite.id()) {
            return Some(*server_suite);
        }
    }
    None
}

/// TLS named groups REALITY can negotiate.
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_X25519MLKEM768: u16 = 0x11ec;
pub const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// Key shares a ClientHello offered, limited to the groups REALITY supports.
pub struct ClientShares {
    pub x25519: Option<[u8; 32]>,
    /// ML-KEM-768 encapsulation key followed by an X25519 public key.
    pub hybrid: Option<Vec<u8>>,
}
impl ClientShares {
    /// The X25519 key REALITY authenticates with: the plain share when both
    /// are present (xtls/reality), otherwise the X25519 half of the hybrid one.
    pub fn auth_key(&self) -> Option<[u8; 32]> {
        self.x25519.or_else(|| {
            let tail = &self.hybrid.as_ref()?[MLKEM768_ENCAPSULATION_KEY_LEN..];
            tail.try_into().ok()
        })
    }
}

fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

/// Returns the key_share extension body of a ClientHello or ServerHello record.
fn key_share_extension(record: &[u8], server: bool) -> Result<&[u8], std::io::Error> {
    let body = record.get(5..).ok_or_else(|| invalid("hello too short"))?;
    let mut reader = BufReader::new(body);
    reader.skip(1 + 3 + 2 + 32)?;
    let session_id_len = reader.read_u8()? as usize;
    reader.skip(session_id_len)?;
    if server {
        reader.skip(3)?;
    } else {
        let cipher_suites_len = reader.read_u16_be()? as usize;
        reader.skip(cipher_suites_len)?;
        let compression_len = reader.read_u8()? as usize;
        reader.skip(compression_len)?;
    }
    let extensions_len = reader.read_u16_be()? as usize;
    let extensions = reader.read_slice(extensions_len)?;
    let mut ext_reader = BufReader::new(extensions);
    while ext_reader.remaining() > 0 {
        let kind = ext_reader.read_u16_be()?;
        let len = ext_reader.read_u16_be()? as usize;
        let data = ext_reader.read_slice(len)?;
        if kind == 51 {
            return Ok(data);
        }
    }
    Err(invalid("KeyShare extension not found"))
}

pub fn extract_client_key_shares(client_hello: &[u8]) -> Result<ClientShares, std::io::Error> {
    let data = key_share_extension(client_hello, false)?;
    let mut reader = BufReader::new(data);
    let list = reader.read_u16_be()? as usize;
    if list + 2 != data.len() {
        return Err(invalid("invalid KeyShare list length"));
    }
    let mut shares = ClientShares {
        x25519: None,
        hybrid: None,
    };
    while reader.position() < data.len() {
        let group = reader.read_u16_be()?;
        let len = reader.read_u16_be()? as usize;
        let key = reader.read_slice(len)?;
        match group {
            GROUP_X25519 if shares.x25519.is_none() => {
                shares.x25519 = Some(
                    key.try_into()
                        .map_err(|_| invalid("invalid X25519 share"))?,
                );
            }
            GROUP_X25519MLKEM768 if shares.hybrid.is_none() => {
                if len != MLKEM768_ENCAPSULATION_KEY_LEN + 32 {
                    return Err(invalid("invalid X25519MLKEM768 share"));
                }
                shares.hybrid = Some(key.to_vec());
            }
            GROUP_X25519 | GROUP_X25519MLKEM768 => return Err(invalid("duplicate key share")),
            _ => {}
        }
    }
    if shares.auth_key().is_none() {
        return Err(invalid("no X25519 or X25519MLKEM768 key share"));
    }
    Ok(shares)
}

/// Returns the group and key exchange bytes a ServerHello selected.
pub fn extract_server_key_share(server_hello: &[u8]) -> Result<(u16, &[u8]), std::io::Error> {
    let data = key_share_extension(server_hello, true)?;
    let mut reader = BufReader::new(data);
    let group = reader.read_u16_be()?;
    let len = reader.read_u16_be()? as usize;
    let key = data.get(4..).unwrap_or_default();
    let expected = match group {
        GROUP_X25519 => 32,
        GROUP_X25519MLKEM768 => MLKEM768_CIPHERTEXT_LEN + 32,
        _ => return Err(invalid("server selected an unsupported key share group")),
    };
    if len != expected || key.len() != len {
        return Err(invalid("invalid server key share"));
    }
    Ok((group, key))
}

/// X25519 between a raw private key and a peer public key.
pub fn x25519(private: &[u8; 32], peer: &[u8]) -> Result<[u8; 32], std::io::Error> {
    use aws_lc_rs::agreement;
    let private = agreement::PrivateKey::from_private_key(&agreement::X25519, private)
        .map_err(|_| std::io::Error::other("Failed to create private key"))?;
    let mut shared = [0u8; 32];
    agreement::agree(
        &private,
        agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
        std::io::Error::other("ECDH failed"),
        |material| {
            shared.copy_from_slice(material);
            Ok(())
        },
    )?;
    Ok(shared)
}
