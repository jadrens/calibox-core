//! `calibox-core keygen`: generates Sudoku v2, REALITY and WireGuard key pairs and credentials.

use std::io::Read;

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rand::{RngCore, rngs::OsRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

const USAGE: &str = "calibox-core keygen [sudoku|reality|wireguard] [options]

Generates a server/client key pair (and user credential for Sudoku v2).
Defaults to 'sudoku' when the protocol name is omitted.

  --private-key <key>   derive public-key and credential from an existing key ('-' reads stdin)
  --json                output JSON instead of key-value lines
  -h, --help            print this help";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Sudoku,
    Reality,
    Wireguard,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SudokuOutput {
    pub private_key: String,
    pub public_key: String,
    pub credential: String,
    pub uid: String,
}

pub fn sudoku_from_raw(raw: [u8; 32]) -> Result<SudokuOutput> {
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    let pub_bytes = *public.as_bytes();
    ensure!(
        pub_bytes.iter().fold(0u8, |a, &b| a | b) != 0,
        "non-contributory X25519 private key"
    );
    let digest = Sha256::digest(raw);
    let mut cred = [0u8; 40];
    cred[..8].copy_from_slice(&digest[..8]);
    cred[8..].copy_from_slice(&pub_bytes);
    let mut uid = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut uid, "{b:02x}");
    }
    Ok(SudokuOutput {
        private_key: URL_SAFE_NO_PAD.encode(raw),
        public_key: URL_SAFE_NO_PAD.encode(pub_bytes),
        credential: URL_SAFE_NO_PAD.encode(cred),
        uid,
    })
}

pub fn sudoku_derive(encoded_private_key: &str) -> Result<SudokuOutput> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded_private_key.trim())
        .map_err(|_| anyhow::anyhow!("invalid Sudoku private-key: expected 43-char base64url"))?;
    let raw: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid Sudoku private-key: expected 32 bytes"))?;
    sudoku_from_raw(raw)
}

pub fn sudoku_generate() -> SudokuOutput {
    loop {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        if let Ok(out) = sudoku_from_raw(raw) {
            return out;
        }
    }
}

pub fn run(args: impl Iterator<Item = String>) -> Result<()> {
    let mut kind: Option<Kind> = None;
    let mut private_key: Option<String> = None;
    let mut as_json = false;
    let mut args = args;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--json" => as_json = true,
            "--private-key" => {
                let val = args.next().context("missing value for --private-key")?;
                private_key = Some(val);
            }
            "sudoku" | "tsudoku" if kind.is_none() => kind = Some(Kind::Sudoku),
            "reality" if kind.is_none() => kind = Some(Kind::Reality),
            "wireguard" | "wg" if kind.is_none() => kind = Some(Kind::Wireguard),
            other if other.starts_with('-') => bail!("unknown option {other}"),
            other => {
                bail!("unknown keygen target {other:?}: expected sudoku, reality or wireguard")
            }
        }
    }

    let resolved_input = match private_key.as_deref() {
        Some("-") => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            Some(buf)
        }
        Some(v) => Some(v.to_owned()),
        None => None,
    };

    match kind.unwrap_or(Kind::Sudoku) {
        Kind::Sudoku => {
            let out = match resolved_input.as_deref() {
                Some(k) => sudoku_derive(k)?,
                None => sudoku_generate(),
            };
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "private-key": out.private_key,
                        "public-key": out.public_key,
                        "credential": out.credential,
                        "uid": out.uid,
                    }))?
                );
            } else {
                println!(
                    "private-key: {}\npublic-key:  {}\ncredential:  {}\nuid:         {}",
                    out.private_key, out.public_key, out.credential, out.uid
                );
            }
        }
        Kind::Reality => {
            let (priv_b64, pub_b64) = x25519_pair(resolved_input.as_deref(), true)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "private-key": priv_b64,
                        "public-key": pub_b64,
                    }))?
                );
            } else {
                println!("private-key: {priv_b64}\npublic-key:  {pub_b64}");
            }
        }
        Kind::Wireguard => {
            let (priv_b64, pub_b64) = x25519_pair(resolved_input.as_deref(), false)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "private-key": priv_b64,
                        "public-key": pub_b64,
                    }))?
                );
            } else {
                println!("private-key: {priv_b64}\npublic-key:  {pub_b64}");
            }
        }
    }
    Ok(())
}

fn x25519_pair(existing: Option<&str>, url_safe: bool) -> Result<(String, String)> {
    let raw: [u8; 32] = match existing {
        Some(s) => {
            let decoded = if url_safe {
                URL_SAFE_NO_PAD.decode(s.trim())
            } else {
                STANDARD.decode(s.trim())
            }
            .map_err(|_| anyhow::anyhow!("invalid private-key encoding"))?;
            decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid private-key length"))?
        }
        None => {
            let mut buf = [0u8; 32];
            OsRng.fill_bytes(&mut buf);
            if !url_safe {
                buf[0] &= 248;
                buf[31] &= 127;
                buf[31] |= 64;
            }
            buf
        }
    };
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    ensure!(
        public.as_bytes().iter().fold(0u8, |a, &b| a | b) != 0,
        "non-contributory X25519 private key"
    );
    let encode = |b: &[u8]| {
        if url_safe {
            URL_SAFE_NO_PAD.encode(b)
        } else {
            STANDARD.encode(b)
        }
    };
    Ok((encode(&raw), encode(public.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudoku_keygen_roundtrip_and_redaction() {
        let generated = sudoku_generate();
        let derived = sudoku_derive(&generated.private_key).unwrap();
        assert_eq!(generated, derived);
        assert_eq!(generated.private_key.len(), 43);
        assert_eq!(generated.public_key.len(), 43);
        assert_eq!(generated.credential.len(), 54);
        assert_eq!(generated.uid.len(), 16);

        let secret_probe = "super-secret-bad-key-material";
        let err = sudoku_derive(secret_probe).unwrap_err().to_string();
        assert!(!err.contains(secret_probe));
    }
}
