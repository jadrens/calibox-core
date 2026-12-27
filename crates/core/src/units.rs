//! Byte size and rate values such as `16 MiB` or `100 Mbps` in config files.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, de::Error as _};

#[derive(Deserialize)]
#[serde(untagged)]
enum NumOrStr {
    Num(u64),
    Str(String),
}

fn split_num_unit(input: &str) -> Result<(&str, String)> {
    let text = input.trim();
    ensure!(!text.is_empty(), "empty byte size or rate value");
    let split = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let num_str = &text[..split];
    ensure!(
        !num_str.is_empty() && num_str.bytes().any(|b| b.is_ascii_digit()),
        "invalid numeric value in '{input}'"
    );
    let unit = text[split..].trim().to_ascii_lowercase();
    Ok((num_str, unit))
}

fn byte_unit_scale(unit: &str) -> Option<u128> {
    match unit {
        "" | "b" | "byte" | "bytes" => Some(1),
        "kb" => Some(1_000),
        "mb" => Some(1_000_000),
        "gb" => Some(1_000_000_000),
        "tb" => Some(1_000_000_000_000),
        "k" | "kib" => Some(1024),
        "m" | "mib" => Some(1024 * 1024),
        "g" | "gib" => Some(1024 * 1024 * 1024),
        "t" | "tib" => Some(1024_u128.pow(4)),
        _ => None,
    }
}

fn bit_rate_unit_scale(unit: &str) -> Option<u128> {
    match unit {
        "bps" => Some(1),
        "kbps" => Some(1_000),
        "mbps" => Some(1_000_000),
        "gbps" => Some(1_000_000_000),
        "tbps" => Some(1_000_000_000_000),
        "kibps" => Some(1024),
        "mibps" => Some(1024 * 1024),
        "gibps" => Some(1024 * 1024 * 1024),
        "tibps" => Some(1024_u128.pow(4)),
        _ => None,
    }
}

fn scale_to_bytes(num_str: &str, scale: u128, bits_to_bytes: bool) -> Result<u64> {
    if !num_str.contains('.') {
        let n: u128 = num_str.parse().context("invalid integer value")?;
        let scaled = n.checked_mul(scale).context("value overflows u64")?;
        let bytes = if bits_to_bytes {
            ensure!(
                n == 0 || scaled >= 8,
                "non-zero rate must be at least 1 B/s"
            );
            scaled / 8
        } else {
            scaled
        };
        return u64::try_from(bytes).context("value overflows u64");
    }
    let value: f64 = num_str.parse().context("invalid decimal value")?;
    ensure!(
        value.is_finite() && value >= 0.0,
        "invalid non-finite or negative value"
    );
    let mut bytes = value * (scale as f64);
    if bits_to_bytes {
        bytes /= 8.0;
    }
    ensure!(bytes.is_finite(), "value overflows u64");
    ensure!(
        value == 0.0 || bytes >= 1.0,
        "non-zero value must be at least 1 byte"
    );
    ensure!(bytes < 18446744073709551616.0_f64, "value overflows u64");
    Ok(bytes as u64)
}

fn parse_byte_size(input: &str) -> Result<u64> {
    let (num_str, unit) = split_num_unit(input)?;
    let scale = byte_unit_scale(&unit)
        .ok_or_else(|| anyhow::anyhow!("unsupported byte size unit '{unit}'"))?;
    scale_to_bytes(num_str, scale, false)
}

fn parse_byte_rate(input: &str) -> Result<u64> {
    let (num_str, unit) = split_num_unit(input)?;
    if let Some(scale) = bit_rate_unit_scale(&unit) {
        return scale_to_bytes(num_str, scale, true);
    }
    let byte_unit = unit
        .strip_suffix("/sec")
        .or_else(|| unit.strip_suffix("/s"))
        .map(str::trim_end)
        .unwrap_or(&unit);
    let scale = byte_unit_scale(byte_unit)
        .ok_or_else(|| anyhow::anyhow!("unsupported byte rate unit '{unit}'"))?;
    scale_to_bytes(num_str, scale, false)
}

pub fn deserialize_byte_size<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::Num(v) => Ok(v),
        NumOrStr::Str(s) => parse_byte_size(&s).map_err(D::Error::custom),
    }
}

pub fn deserialize_byte_rate<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::Num(v) => Ok(v),
        NumOrStr::Str(s) => parse_byte_rate(&s).map_err(D::Error::custom),
    }
}

pub fn parse_bit_rate(input: &str) -> Result<u64> {
    let (num_str, unit) = split_num_unit(input)?;
    if let Some(scale) = bit_rate_unit_scale(if unit.is_empty() { "bps" } else { &unit }) {
        return scale_to_bytes(num_str, scale, true);
    }
    if let Some(byte_unit) = unit
        .strip_suffix("/sec")
        .or_else(|| unit.strip_suffix("/s"))
        .map(str::trim_end)
        && !matches!(byte_unit, "k" | "m" | "g" | "t")
        && let Some(scale) = byte_unit_scale(byte_unit)
    {
        return scale_to_bytes(num_str, scale, false);
    }
    anyhow::bail!("unsupported bit rate unit '{unit}'")
}

pub fn deserialize_opt_bit_rate<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::Num(v) => Ok(Some(v)),
        NumOrStr::Str(s) => parse_bit_rate(&s).map(Some).map_err(D::Error::custom),
    }
}

pub fn deserialize_opt_byte_rate<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_byte_rate(deserializer).map(Some)
}
