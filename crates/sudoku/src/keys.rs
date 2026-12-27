// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/session/keys.go (GPL-3.0).

use std::fmt;

use anyhow::{Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::crypto::{random_bytes, x25519_public};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Uid(pub [u8; 8]);

impl Uid {
    pub fn to_hex(self) -> String {
        let mut s = String::with_capacity(16);
        for b in self.0 {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    }
}

impl fmt::Debug for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uid({})", self.to_hex())
    }
}

impl fmt::Display for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone)]
pub struct PrivateKey([u8; 32]);

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

impl PrivateKey {
    pub fn generate() -> Self {
        Self(random_bytes::<32>())
    }

    pub fn parse(encoded: &str) -> Result<Self> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|_| anyhow::anyhow!("sudoku: malformed private key"))?;
        let Ok(bytes) = <[u8; 32]>::try_from(raw.as_slice()) else {
            bail!("sudoku: malformed private key");
        };
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(x25519_public(&self.0))
    }

    pub fn uid(&self) -> Uid {
        let digest = Sha256::digest(self.0);
        let mut u = [0u8; 8];
        u.copy_from_slice(&digest[..8]);
        Uid(u)
    }

    pub fn credential(&self) -> Credential {
        Credential {
            uid: self.uid(),
            public_key: self.public_key(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey(pub [u8; 32]);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(...)")
    }
}

impl PublicKey {
    pub fn parse(encoded: &str) -> Result<Self> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|_| anyhow::anyhow!("sudoku: malformed public key"))?;
        let Ok(bytes) = <[u8; 32]>::try_from(raw.as_slice()) else {
            bail!("sudoku: malformed public key");
        };
        Ok(Self(bytes))
    }

    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Credential {
    pub uid: Uid,
    pub public_key: PublicKey,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Credential(uid={})", self.uid)
    }
}

impl Credential {
    pub fn parse(encoded: &str) -> Result<Self> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|_| anyhow::anyhow!("sudoku: malformed credential"))?;
        if raw.len() != 40 {
            bail!("sudoku: malformed credential");
        }
        let mut uid = [0u8; 8];
        let mut pub_bytes = [0u8; 32];
        uid.copy_from_slice(&raw[..8]);
        pub_bytes.copy_from_slice(&raw[8..40]);
        Ok(Self {
            uid: Uid(uid),
            public_key: PublicKey(pub_bytes),
        })
    }

    pub fn encode(&self) -> String {
        let mut buf = [0u8; 40];
        buf[..8].copy_from_slice(&self.uid.0);
        buf[8..].copy_from_slice(&self.public_key.0);
        URL_SAFE_NO_PAD.encode(buf)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedKeys {
    pub private_key: String,
    pub public_key: String,
    pub credential: String,
    pub uid: String,
}

impl fmt::Debug for GeneratedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKeys")
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .field("credential", &"<redacted>")
            .field("uid", &self.uid)
            .finish()
    }
}

pub fn generate_keys() -> GeneratedKeys {
    let priv_key = PrivateKey::generate();
    derive_keys_from_private(&priv_key)
}

pub fn derive_keys(private_key_b64: &str) -> Result<GeneratedKeys> {
    let priv_key = PrivateKey::parse(private_key_b64)?;
    Ok(derive_keys_from_private(&priv_key))
}

fn derive_keys_from_private(priv_key: &PrivateKey) -> GeneratedKeys {
    let pub_key = priv_key.public_key();
    let cred = priv_key.credential();
    GeneratedKeys {
        private_key: priv_key.encode(),
        public_key: pub_key.encode(),
        credential: cred.encode(),
        uid: cred.uid.to_hex(),
    }
}
