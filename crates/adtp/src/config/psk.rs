use serde::{Deserialize, Deserializer, de::Error as _};

fn parse_psk_str(raw: &str) -> std::result::Result<[u8; 32], String> {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    };
    let s = raw.trim();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| "invalid hex psk".to_string())?;
        }
        return Ok(out);
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(s)
            && bytes.len() == 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
    }
    Err("psk must be a 32-byte array, 64-char hex string, or base64-encoded 32-byte key".into())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PskRepr {
    Bytes([u8; 32]),
    Text(String),
}

impl PskRepr {
    fn into_key(self) -> std::result::Result<[u8; 32], String> {
        match self {
            Self::Bytes(b) => Ok(b),
            Self::Text(s) => parse_psk_str(&s),
        }
    }
}

pub(super) fn deserialize_opt_psk<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<[u8; 32]>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<PskRepr>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(PskRepr::Text(ref s)) if s.trim().is_empty() => Ok(None),
        Some(repr) => repr.into_key().map(Some).map_err(D::Error::custom),
    }
}

pub(super) fn deserialize_psks<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<[u8; 32]>, D::Error>
where
    D: Deserializer<'de>,
{
    let items = Vec::<PskRepr>::deserialize(deserializer)?;
    items
        .into_iter()
        .map(|item| item.into_key().map_err(D::Error::custom))
        .collect()
}
