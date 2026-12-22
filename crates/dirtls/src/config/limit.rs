use calibox_transport::units::{deserialize_byte_rate, deserialize_byte_size};
use serde::Deserialize;

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LimitFallback {
    #[serde(default, deserialize_with = "deserialize_byte_size")]
    pub after: u64,
    #[serde(default, deserialize_with = "deserialize_byte_rate")]
    pub rate: u64,
    #[serde(default, deserialize_with = "deserialize_byte_rate")]
    pub burst_rate: u64,
}
