use crate::splice::key;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::sync::Arc;

pub type Id = [u8; 16];

pub fn user_id(input: &str) -> Result<Id> {
    uuid::Uuid::parse_str(input)
        .map(|id| id.into_bytes())
        .map_err(|_| anyhow::anyhow!("invalid VLESS identity"))
}

pub(super) fn short_id(value: &str) -> Result<[u8; 8]> {
    ensure!(
        value.len() <= 16
            && value.len().is_multiple_of(2)
            && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid REALITY short ID"
    );
    let mut id = [0; 8];
    for (i, b) in id.iter_mut().take(value.len() / 2).enumerate() {
        *b = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)?;
    }
    Ok(id)
}

pub(super) fn client_version(input: &str) -> Result<[u8; 3]> {
    ensure!(!input.is_empty(), "invalid client version");
    let mut version = [0u8; 3];
    for (count, part) in input.split('.').enumerate() {
        ensure!(
            count < 3 && !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
            "invalid client version"
        );
        version[count] = part.parse::<u8>().context("invalid client version")?;
    }
    Ok(version)
}

pub(super) fn mldsa65_verify(
    input: &str,
) -> Result<Arc<[u8; calibox_reality::MLDSA65_PUBLIC_KEY_LEN]>> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let bytes = URL_SAFE_NO_PAD
        .decode(input)
        .context("invalid mldsa65-verify")?;
    let key: [u8; calibox_reality::MLDSA65_PUBLIC_KEY_LEN] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid mldsa65-verify length"))?;
    calibox_reality::validate_mldsa65_verify(&key)?;
    Ok(Arc::new(key))
}

pub(super) fn mldsa65_seed(
    input: &str,
    private_key: &[u8; 32],
) -> Result<[u8; calibox_reality::MLDSA65_SEED_LEN]> {
    let seed = key(input).context("invalid mldsa65-seed")?;
    ensure!(
        seed != *private_key,
        "mldsa65-seed must differ from private-key"
    );
    calibox_reality::mldsa65_public_key(&seed)?;
    Ok(seed)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VerLimit {
    #[serde(default = "enabled", rename = "enable")]
    pub enabled: bool,
    pub min: Option<String>,
    pub max: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EmptyConfig {}

pub(super) fn enabled() -> bool {
    true
}

pub(super) fn xhttp_alpn() -> Vec<String> {
    vec!["h2".to_owned(), "http/1.1".to_owned()]
}
