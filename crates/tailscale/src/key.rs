//! Curve25519 keys in the text form that the control server uses, such as `nodekey:` and 64 hex
//! digits. None of these types prints a private key.
use anyhow::{Context, Result};
use x25519_dalek::{PublicKey, StaticSecret};

pub(crate) type Public = [u8; 32];

pub(crate) const MACHINE: &str = "mkey:";
pub(crate) const NODE: &str = "nodekey:";
pub(crate) const DISCO: &str = "discokey:";

pub(crate) fn parse(prefix: &str, text: &str) -> Result<Public> {
    let digits = text
        .strip_prefix(prefix)
        .context("unexpected kind of key")?;
    let mut key = [0; 32];
    hex::decode_to_slice(digits, &mut key).context("invalid key")?;
    Ok(key)
}

pub(crate) fn format(prefix: &str, key: &Public) -> String {
    format!("{prefix}{}", hex::encode(key))
}

#[derive(Clone)]
pub(crate) struct Private(pub(crate) StaticSecret);

impl Private {
    pub(crate) fn random() -> Self {
        Self(StaticSecret::random_from_rng(rand::rngs::OsRng))
    }

    pub(crate) fn from_hex(text: &str) -> Result<Self> {
        let mut key = [0; 32];
        hex::decode_to_slice(text, &mut key).context("invalid private key")?;
        Ok(Self(key.into()))
    }

    pub(crate) fn to_hex(&self) -> String {
        hex::encode(self.0.as_bytes())
    }

    pub(crate) fn public(&self) -> Public {
        PublicKey::from(&self.0).to_bytes()
    }

    pub(crate) fn exchange(&self, other: &Public) -> [u8; 32] {
        self.0.diffie_hellman(&PublicKey::from(*other)).to_bytes()
    }

    /// The NaCl box shared with another key.
    pub(crate) fn sealer(&self, other: &Public) -> Sealer {
        Sealer(crypto_box::SalsaBox::new(
            &crypto_box::PublicKey::from(*other),
            &crypto_box::SecretKey::from(self.0.to_bytes()),
        ))
    }
}

const NONCE: usize = 24;

/// Encrypts messages between two keys. The nonce comes first in a message.
pub(crate) struct Sealer(crypto_box::SalsaBox);

impl Sealer {
    pub(crate) fn seal(&self, data: &[u8]) -> Vec<u8> {
        use crypto_box::aead::Aead;
        let nonce: [u8; NONCE] = rand::random();
        let sealed = self.0.encrypt(&nonce.into(), data);
        let mut message = nonce.to_vec();
        message.extend(sealed.expect("messages are short"));
        message
    }

    pub(crate) fn open(&self, message: &[u8]) -> Option<Vec<u8>> {
        use crypto_box::aead::Aead;
        let (nonce, sealed) = message.split_at_checked(NONCE)?;
        self.0.decrypt(nonce.into(), sealed).ok()
    }
}
