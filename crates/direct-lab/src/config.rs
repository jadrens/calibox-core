use anyhow::{Result, ensure};
use calibox_transport::net::{HappyEyeballs, TcpCongestion, TcpCongestionConfig};
use serde::{
    Deserialize, Deserializer,
    de::{self, Error as _, MapAccess, SeqAccess, Visitor},
};
use std::{fmt, path::PathBuf, time::Duration};
use tokio::net::TcpStream;

fn default_true() -> bool {
    true
}

fn default_try_delay_ms() -> u64 {
    250
}

fn default_interleave() -> usize {
    1
}

fn default_max_concurrent_try() -> usize {
    4
}

pub(crate) const MAX_TLS_RECORD_LEN: usize = 16384;
const MAX_SPLIT_POINTS: usize = 16;
const MAX_WRITE_DELAY_MS: u64 = 500;
const MAX_SIGNED_OFFSET: i32 = 16383;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HappyEyeballsOptions {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_try_delay_ms")]
    pub try_delay_ms: u64,
    #[serde(default)]
    #[serde(rename = "enable-prioritize-ipv6")]
    pub prioritize_ipv6: Option<bool>,
    #[serde(default = "default_interleave")]
    pub interleave: usize,
    #[serde(default = "default_max_concurrent_try")]
    pub max_concurrent_try: usize,
}

impl Default for HappyEyeballsOptions {
    fn default() -> Self {
        Self {
            enable: true,
            try_delay_ms: default_try_delay_ms(),
            prioritize_ipv6: None,
            interleave: default_interleave(),
            max_concurrent_try: default_max_concurrent_try(),
        }
    }
}

/// Validated while decoding, so a decoded node never holds a bad value.
fn deserialize_tcp_congestion<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<TcpCongestion>, D::Error> {
    TcpCongestionConfig::deserialize(deserializer)?
        .resolve()
        .map_err(D::Error::custom)
}

/// Congestion control for the calibox -> target leg of one direct-lab outbound.
#[derive(Clone, Debug)]
pub struct DirectLabCongestion {
    cc: TcpCongestion,
    /// Separates this node's path history from other nodes.
    scope: u64,
}

impl DirectLabCongestion {
    pub fn apply(&self, socket: &TcpStream) -> Option<&'static str> {
        calibox_transport::net::apply_tcp_congestion(socket, &self.cc, self.scope)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitPoint {
    Offset(u16),
    SubHeader,
    Extensions,
    ExtensionsLen,
    SniStart,
    SniMid,
    MidSld,
    SniOffset(i32),
    ExtensionsOffset(i32),
    HostStart,
    HostMid,
    Mid,
    Random,
}

impl SplitPoint {
    fn parse_offset_str(raw: &str, min: i32, max: i32) -> std::result::Result<i32, String> {
        let val: i32 = raw
            .parse()
            .map_err(|_| format!("invalid split offset '{raw}'"))?;
        if !(min..=max).contains(&val) {
            return Err(format!("split offset {val} out of range [{min}, {max}]"));
        }
        Ok(val)
    }

    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        let s = raw.trim().to_ascii_lowercase();
        match s.as_str() {
            "sub-header" | "header" => return Ok(Self::SubHeader),
            "extensions" | "before-extensions" => return Ok(Self::Extensions),
            "extensions-len" => return Ok(Self::ExtensionsLen),
            "sni-start" | "sni" => return Ok(Self::SniStart),
            "sni-mid" => return Ok(Self::SniMid),
            "midsld" => return Ok(Self::MidSld),
            "host-start" | "host" => return Ok(Self::HostStart),
            "host-mid" => return Ok(Self::HostMid),
            "mid" | "half" => return Ok(Self::Mid),
            "random" => return Ok(Self::Random),
            _ => {}
        }
        if let Some(num) = s.strip_suffix("+s") {
            let delta = Self::parse_offset_str(num, -MAX_SIGNED_OFFSET, MAX_SIGNED_OFFSET)?;
            return Ok(Self::SniOffset(delta));
        }
        if let Some(num) = s.strip_prefix("sni+") {
            let delta = Self::parse_offset_str(num, 0, MAX_SIGNED_OFFSET)?;
            return Ok(Self::SniOffset(delta));
        }
        if let Some(num) = s.strip_prefix("sni-") {
            let delta = Self::parse_offset_str(num, 0, MAX_SIGNED_OFFSET)?;
            return Ok(Self::SniOffset(-delta));
        }
        if let Some(num) = s.strip_suffix("+e") {
            let delta = Self::parse_offset_str(num, -MAX_SIGNED_OFFSET, MAX_SIGNED_OFFSET)?;
            return Ok(Self::ExtensionsOffset(delta));
        }
        if let Some(num) = s.strip_prefix("extensions+") {
            let delta = Self::parse_offset_str(num, 0, MAX_SIGNED_OFFSET)?;
            return Ok(Self::ExtensionsOffset(delta));
        }
        if let Some(num) = s.strip_prefix("extensions-") {
            let delta = Self::parse_offset_str(num, 0, MAX_SIGNED_OFFSET)?;
            return Ok(Self::ExtensionsOffset(-delta));
        }
        Err(format!("unknown split position '{raw}'"))
    }

    pub fn from_u64(val: u64) -> std::result::Result<Self, String> {
        if val == 0 || val >= MAX_TLS_RECORD_LEN as u64 {
            return Err(format!(
                "numeric split position {val} must be between 1 and {}",
                MAX_TLS_RECORD_LEN - 1
            ));
        }
        Ok(Self::Offset(val as u16))
    }

    pub fn validate(&self) -> Result<()> {
        match *self {
            Self::Offset(n) => ensure!(
                n >= 1 && (n as usize) < MAX_TLS_RECORD_LEN,
                "split position offset {n} must be between 1 and {}",
                MAX_TLS_RECORD_LEN - 1
            ),
            Self::SniOffset(delta) | Self::ExtensionsOffset(delta) => ensure!(
                (-MAX_SIGNED_OFFSET..=MAX_SIGNED_OFFSET).contains(&delta),
                "split position delta {delta} must be between -{MAX_SIGNED_OFFSET} and {MAX_SIGNED_OFFSET}"
            ),
            Self::SubHeader
            | Self::Extensions
            | Self::ExtensionsLen
            | Self::SniStart
            | Self::SniMid
            | Self::MidSld
            | Self::HostStart
            | Self::HostMid
            | Self::Mid
            | Self::Random => {}
        }
        Ok(())
    }

    pub(crate) fn uses_tls_layout(self) -> bool {
        matches!(
            self,
            Self::SubHeader
                | Self::Extensions
                | Self::ExtensionsLen
                | Self::SniStart
                | Self::SniMid
                | Self::MidSld
                | Self::SniOffset(_)
                | Self::ExtensionsOffset(_)
                | Self::HostStart
                | Self::HostMid
                | Self::Random
        )
    }

    pub(crate) fn uses_http_layout(self) -> bool {
        matches!(
            self,
            Self::HostStart
                | Self::HostMid
                | Self::SniStart
                | Self::SniMid
                | Self::MidSld
                | Self::SniOffset(_)
                | Self::Random
        )
    }
}

impl<'de> Deserialize<'de> for SplitPoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct SplitPointVisitor;

        impl<'de> Visitor<'de> for SplitPointVisitor {
            type Value = SplitPoint;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a positive byte offset or named split position string")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                SplitPoint::from_u64(v).map_err(E::custom)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                if v <= 0 {
                    return Err(E::custom(format!(
                        "numeric split position {v} must be between 1 and {}",
                        MAX_TLS_RECORD_LEN - 1
                    )));
                }
                SplitPoint::from_u64(v as u64).map_err(E::custom)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                SplitPoint::parse_str(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(SplitPointVisitor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientHelloSplitPosition {
    Single(SplitPoint),
    Multiple(Vec<SplitPoint>),
}

impl Default for ClientHelloSplitPosition {
    fn default() -> Self {
        Self::Single(SplitPoint::SniMid)
    }
}

impl ClientHelloSplitPosition {
    pub fn as_slice(&self) -> &[SplitPoint] {
        match self {
            Self::Single(p) => std::slice::from_ref(p),
            Self::Multiple(list) => list.as_slice(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let points = self.as_slice();
        ensure!(
            !points.is_empty(),
            "tls-record-clienthello-split.position must not be empty"
        );
        ensure!(
            points.len() <= MAX_SPLIT_POINTS,
            "tls-record-clienthello-split.position supports at most {MAX_SPLIT_POINTS} cut points"
        );
        for p in points {
            p.validate()?;
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ClientHelloSplitPosition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct PositionVisitor;

        impl<'de> Visitor<'de> for PositionVisitor {
            type Value = ClientHelloSplitPosition;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str(
                    "a split position integer, string, or non-empty list of split positions",
                )
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(ClientHelloSplitPosition::Single(
                    SplitPoint::from_u64(v).map_err(E::custom)?,
                ))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                if v <= 0 {
                    return Err(E::custom(format!(
                        "numeric split position {v} must be between 1 and {}",
                        MAX_TLS_RECORD_LEN - 1
                    )));
                }
                Ok(ClientHelloSplitPosition::Single(
                    SplitPoint::from_u64(v as u64).map_err(E::custom)?,
                ))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(ClientHelloSplitPosition::Single(
                    SplitPoint::parse_str(v).map_err(E::custom)?,
                ))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut points = Vec::new();
                while let Some(point) = seq.next_element::<SplitPoint>()? {
                    if points.len() >= MAX_SPLIT_POINTS {
                        return Err(de::Error::custom(format!(
                            "tls-record-clienthello-split.position supports at most {MAX_SPLIT_POINTS} cut points"
                        )));
                    }
                    points.push(point);
                }
                if points.is_empty() {
                    return Err(de::Error::custom(
                        "tls-record-clienthello-split.position must not be empty",
                    ));
                }
                Ok(ClientHelloSplitPosition::Multiple(points))
            }
        }

        deserializer.deserialize_any(PositionVisitor)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct TlsRecordClientHelloSplitOptions {
    pub enable: bool,
    pub position: ClientHelloSplitPosition,
    pub heterogeneous_version: bool,
    #[serde(default = "default_true")]
    pub split_write: bool,
    pub write_delay_ms: u64,
}

impl Default for TlsRecordClientHelloSplitOptions {
    fn default() -> Self {
        Self {
            enable: false,
            position: ClientHelloSplitPosition::default(),
            heterogeneous_version: false,
            split_write: true,
            write_delay_ms: 0,
        }
    }
}

impl TlsRecordClientHelloSplitOptions {
    pub fn validate(&self) -> Result<()> {
        self.position.validate()?;
        ensure!(
            self.write_delay_ms <= MAX_WRITE_DELAY_MS,
            "tls-record-clienthello-split.write-delay-ms must be <= {MAX_WRITE_DELAY_MS}"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsServerNameType {
    #[serde(alias = "append-dot")]
    AppendPoint,
    Remove,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct TlsServerNameOptions {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(rename = "type")]
    pub kind: Option<TlsServerNameType>,
}

impl Default for TlsServerNameOptions {
    fn default() -> Self {
        Self {
            enable: true,
            kind: None,
        }
    }
}

impl TlsServerNameOptions {
    pub fn validate(&self) -> Result<()> {
        if self.enable {
            ensure!(
                self.kind.is_some(),
                "tls-server-name.type is required when tls-server-name is enabled"
            );
        }
        Ok(())
    }

    pub fn active_type(&self) -> Option<TlsServerNameType> {
        self.enable.then_some(self.kind).flatten()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicReservedBits {
    B00,
    B01,
    B10,
    B11,
}

impl QuicReservedBits {
    pub fn bits(self) -> u8 {
        match self {
            Self::B00 => 0b00,
            Self::B01 => 0b01,
            Self::B10 => 0b10,
            Self::B11 => 0b11,
        }
    }

    pub fn header_mask(self) -> u8 {
        (self.bits() & 0x03) << 2
    }

    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        match raw.trim() {
            "00" => Ok(Self::B00),
            "01" => Ok(Self::B01),
            "10" => Ok(Self::B10),
            "11" => Ok(Self::B11),
            _ => Err("quic-reserved-bits must be one of 00, 01, 10, 11".to_owned()),
        }
    }

    pub fn from_u64(val: u64) -> std::result::Result<Self, String> {
        match val {
            0 => Ok(Self::B00),
            1 => Ok(Self::B01),
            10 => Ok(Self::B10),
            11 => Ok(Self::B11),
            _ => Err("quic-reserved-bits must be one of 00, 01, 10, 11".to_owned()),
        }
    }
}

impl<'de> Deserialize<'de> for QuicReservedBits {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct QuicReservedBitsVisitor;

        impl<'de> Visitor<'de> for QuicReservedBitsVisitor {
            type Value = QuicReservedBits;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("one of 00, 01, 10, 11")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                QuicReservedBits::from_u64(v).map_err(E::custom)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                if v < 0 {
                    return Err(E::custom(
                        "quic-reserved-bits must be one of 00, 01, 10, 11",
                    ));
                }
                QuicReservedBits::from_u64(v as u64).map_err(E::custom)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                QuicReservedBits::parse_str(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(QuicReservedBitsVisitor)
    }
}

const MAX_LEADING_PADDING: usize = 512;
const MAX_BOGUS_OFFSET: u64 = 65535;
const MAX_BOGUS_LENGTH: usize = 256;
const MAX_DUAL_GAP: usize = 256;
const MAX_QUIC_VARINT: u64 = (1u64 << 62) - 1;

fn deserialize_bool_or_struct<'de, D, T, M>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + From<bool> + From<M>,
    M: Deserialize<'de>,
{
    struct BoolOrMap<T, M>(std::marker::PhantomData<(T, M)>);

    impl<'de, T, M> Visitor<'de> for BoolOrMap<T, M>
    where
        T: Default + From<bool> + From<M>,
        M: Deserialize<'de>,
    {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a boolean or an options object")
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
            Ok(T::from(v))
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<Self::Value, A::Error> {
            let inner = M::deserialize(de::value::MapAccessDeserializer::new(map))?;
            Ok(T::from(inner))
        }
    }

    deserializer.deserialize_any(BoolOrMap::<T, M>(std::marker::PhantomData))
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct QuicCryptoSplitOptions {
    pub enable: bool,
    pub position: ClientHelloSplitPosition,
    pub leading_padding: usize,
}

impl QuicCryptoSplitOptions {
    pub fn validate(&self) -> Result<()> {
        self.position.validate()?;
        ensure!(
            self.leading_padding <= MAX_LEADING_PADDING,
            "quic-crypto-split.leading-padding must be <= {MAX_LEADING_PADDING}"
        );
        Ok(())
    }
}

fn default_bogus_offset() -> u64 {
    4096
}

fn default_bogus_length() -> usize {
    32
}

fn default_bogus_padding() -> usize {
    16
}

#[derive(Clone, Debug)]
pub struct QuicCryptoBogusFrameOptions {
    pub enable: bool,
    pub offset: u64,
    pub length: usize,
    pub padding: usize,
}

impl Default for QuicCryptoBogusFrameOptions {
    fn default() -> Self {
        Self {
            enable: false,
            offset: default_bogus_offset(),
            length: default_bogus_length(),
            padding: default_bogus_padding(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct QuicCryptoBogusFrameMap {
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default = "default_bogus_offset")]
    offset: u64,
    #[serde(default = "default_bogus_length")]
    length: usize,
    #[serde(default = "default_bogus_padding")]
    padding: usize,
}

impl Default for QuicCryptoBogusFrameMap {
    fn default() -> Self {
        Self {
            enable: true,
            offset: default_bogus_offset(),
            length: default_bogus_length(),
            padding: default_bogus_padding(),
        }
    }
}

impl From<bool> for QuicCryptoBogusFrameOptions {
    fn from(enable: bool) -> Self {
        Self {
            enable,
            ..Self::default()
        }
    }
}

impl From<QuicCryptoBogusFrameMap> for QuicCryptoBogusFrameOptions {
    fn from(m: QuicCryptoBogusFrameMap) -> Self {
        Self {
            enable: m.enable,
            offset: m.offset,
            length: m.length,
            padding: m.padding,
        }
    }
}

impl<'de> Deserialize<'de> for QuicCryptoBogusFrameOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_bool_or_struct::<D, Self, QuicCryptoBogusFrameMap>(deserializer)
    }
}

impl QuicCryptoBogusFrameOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_BOGUS_OFFSET).contains(&self.offset),
            "quic-crypto-bogus-frame.offset must be between 1 and {MAX_BOGUS_OFFSET}"
        );
        ensure!(
            (1..=MAX_BOGUS_LENGTH).contains(&self.length),
            "quic-crypto-bogus-frame.length must be between 1 and {MAX_BOGUS_LENGTH}"
        );
        ensure!(
            self.padding <= MAX_DUAL_GAP,
            "quic-crypto-bogus-frame.padding must be <= {MAX_DUAL_GAP}"
        );
        Ok(())
    }
}

fn default_dual_leading_padding() -> usize {
    12
}

fn default_dual_gap() -> usize {
    10
}

#[derive(Clone, Debug)]
pub struct QuicDualSniOptions {
    pub enable: bool,
    pub leading_padding: usize,
    pub gap: usize,
}

impl Default for QuicDualSniOptions {
    fn default() -> Self {
        Self {
            enable: false,
            leading_padding: default_dual_leading_padding(),
            gap: default_dual_gap(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct QuicDualSniMap {
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default = "default_dual_leading_padding")]
    leading_padding: usize,
    #[serde(default = "default_dual_gap")]
    gap: usize,
}

impl Default for QuicDualSniMap {
    fn default() -> Self {
        Self {
            enable: true,
            leading_padding: default_dual_leading_padding(),
            gap: default_dual_gap(),
        }
    }
}

impl From<bool> for QuicDualSniOptions {
    fn from(enable: bool) -> Self {
        Self {
            enable,
            ..Self::default()
        }
    }
}

impl From<QuicDualSniMap> for QuicDualSniOptions {
    fn from(m: QuicDualSniMap) -> Self {
        Self {
            enable: m.enable,
            leading_padding: m.leading_padding,
            gap: m.gap,
        }
    }
}

impl<'de> Deserialize<'de> for QuicDualSniOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_bool_or_struct::<D, Self, QuicDualSniMap>(deserializer)
    }
}

impl QuicDualSniOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.leading_padding <= MAX_DUAL_GAP,
            "quic-dualsni.leading-padding must be <= {MAX_DUAL_GAP}"
        );
        ensure!(
            self.gap <= MAX_DUAL_GAP,
            "quic-dualsni.gap must be <= {MAX_DUAL_GAP}"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct QuicSniPunycodeHexOptions {
    pub enable: bool,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct QuicSniPunycodeHexMap {
    #[serde(default = "default_true")]
    enable: bool,
}

impl Default for QuicSniPunycodeHexMap {
    fn default() -> Self {
        Self { enable: true }
    }
}

impl From<bool> for QuicSniPunycodeHexOptions {
    fn from(enable: bool) -> Self {
        Self { enable }
    }
}

impl From<QuicSniPunycodeHexMap> for QuicSniPunycodeHexOptions {
    fn from(m: QuicSniPunycodeHexMap) -> Self {
        Self { enable: m.enable }
    }
}

impl<'de> Deserialize<'de> for QuicSniPunycodeHexOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_bool_or_struct::<D, Self, QuicSniPunycodeHexMap>(deserializer)
    }
}

fn default_ack_largest() -> u64 {
    10_000_000
}

#[derive(Clone, Debug)]
pub struct QuicAckPrefixOptions {
    pub enable: bool,
    pub largest_acked: u64,
}

impl Default for QuicAckPrefixOptions {
    fn default() -> Self {
        Self {
            enable: false,
            largest_acked: default_ack_largest(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct QuicAckPrefixMap {
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default = "default_ack_largest")]
    largest_acked: u64,
}

impl Default for QuicAckPrefixMap {
    fn default() -> Self {
        Self {
            enable: true,
            largest_acked: default_ack_largest(),
        }
    }
}

impl From<bool> for QuicAckPrefixOptions {
    fn from(enable: bool) -> Self {
        Self {
            enable,
            ..Self::default()
        }
    }
}

impl From<QuicAckPrefixMap> for QuicAckPrefixOptions {
    fn from(m: QuicAckPrefixMap) -> Self {
        Self {
            enable: m.enable,
            largest_acked: m.largest_acked,
        }
    }
}

impl<'de> Deserialize<'de> for QuicAckPrefixOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_bool_or_struct::<D, Self, QuicAckPrefixMap>(deserializer)
    }
}

impl QuicAckPrefixOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.largest_acked <= MAX_QUIC_VARINT,
            "quic-ack-prefix.largest-acked must be <= {MAX_QUIC_VARINT}"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct TcpSplitOptions {
    pub enable: bool,
    pub position: ClientHelloSplitPosition,
    pub write_delay_ms: u64,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct TcpSplitMap {
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default)]
    position: ClientHelloSplitPosition,
    #[serde(default)]
    write_delay_ms: u64,
}

impl Default for TcpSplitMap {
    fn default() -> Self {
        Self {
            enable: true,
            position: ClientHelloSplitPosition::default(),
            write_delay_ms: 0,
        }
    }
}

impl From<bool> for TcpSplitOptions {
    fn from(enable: bool) -> Self {
        Self {
            enable,
            ..Self::default()
        }
    }
}

impl From<TcpSplitMap> for TcpSplitOptions {
    fn from(m: TcpSplitMap) -> Self {
        Self {
            enable: m.enable,
            position: m.position,
            write_delay_ms: m.write_delay_ms,
        }
    }
}

impl<'de> Deserialize<'de> for TcpSplitOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_bool_or_struct::<D, Self, TcpSplitMap>(deserializer)
    }
}

impl TcpSplitOptions {
    pub fn validate(&self) -> Result<()> {
        self.position.validate()?;
        ensure!(
            self.write_delay_ms <= MAX_WRITE_DELAY_MS,
            "tcp-split.write-delay-ms must be <= {MAX_WRITE_DELAY_MS}"
        );
        Ok(())
    }

    pub(crate) fn uses_tls_layout(&self) -> bool {
        self.enable && self.position.as_slice().iter().any(|p| p.uses_tls_layout())
    }

    pub(crate) fn uses_http_layout(&self) -> bool {
        self.enable && self.position.as_slice().iter().any(|p| p.uses_http_layout())
    }
}

fn default_oob_position() -> SplitPoint {
    SplitPoint::Offset(1)
}

fn default_oob_byte() -> u8 {
    0x61
}

#[derive(Clone, Debug)]
pub struct TcpOobOptions {
    pub enable: bool,
    pub position: SplitPoint,
    pub byte: u8,
}

impl Default for TcpOobOptions {
    fn default() -> Self {
        Self {
            enable: false,
            position: default_oob_position(),
            byte: default_oob_byte(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct TcpOobMap {
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default = "default_oob_position")]
    position: SplitPoint,
    #[serde(default = "default_oob_byte")]
    byte: u8,
}

impl Default for TcpOobMap {
    fn default() -> Self {
        Self {
            enable: true,
            position: default_oob_position(),
            byte: default_oob_byte(),
        }
    }
}

impl From<bool> for TcpOobOptions {
    fn from(enable: bool) -> Self {
        Self {
            enable,
            ..Self::default()
        }
    }
}

impl From<TcpOobMap> for TcpOobOptions {
    fn from(m: TcpOobMap) -> Self {
        Self {
            enable: m.enable,
            position: m.position,
            byte: m.byte,
        }
    }
}

impl<'de> Deserialize<'de> for TcpOobOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_bool_or_struct::<D, Self, TcpOobMap>(deserializer)
    }
}

impl TcpOobOptions {
    pub fn validate(&self) -> Result<()> {
        self.position.validate()?;
        Ok(())
    }

    pub(crate) fn uses_tls_layout(&self) -> bool {
        self.enable && self.position.uses_tls_layout()
    }

    pub(crate) fn uses_http_layout(&self) -> bool {
        self.enable && self.position.uses_http_layout()
    }
}

#[derive(Clone, Debug, Default)]
pub struct HttpCrlfPrefixOptions {
    pub enable: bool,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct HttpCrlfPrefixMap {
    #[serde(default = "default_true")]
    enable: bool,
}

impl Default for HttpCrlfPrefixMap {
    fn default() -> Self {
        Self { enable: true }
    }
}

impl From<bool> for HttpCrlfPrefixOptions {
    fn from(enable: bool) -> Self {
        Self { enable }
    }
}

impl From<HttpCrlfPrefixMap> for HttpCrlfPrefixOptions {
    fn from(m: HttpCrlfPrefixMap) -> Self {
        Self { enable: m.enable }
    }
}

impl<'de> Deserialize<'de> for HttpCrlfPrefixOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_bool_or_struct::<D, Self, HttpCrlfPrefixMap>(deserializer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpHostEvasionMode {
    AbsoluteUriDecoy,
    AbsoluteUriEmpty,
    Http10Absolute,
    HostTab,
    LfOnly,
}

fn default_decoy_host() -> String {
    "example.com".to_owned()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HttpHostEvasionOptions {
    #[serde(default = "default_true")]
    pub enable: bool,
    pub mode: Option<HttpHostEvasionMode>,
    #[serde(default = "default_decoy_host")]
    pub decoy_host: String,
}

impl Default for HttpHostEvasionOptions {
    fn default() -> Self {
        Self {
            enable: true,
            mode: None,
            decoy_host: default_decoy_host(),
        }
    }
}

impl HttpHostEvasionOptions {
    pub fn validate(&self) -> Result<()> {
        if self.enable {
            ensure!(
                self.mode.is_some(),
                "http-host-evasion.mode is required when http-host-evasion is enabled"
            );
            ensure!(
                !self.decoy_host.is_empty()
                    && !self
                        .decoy_host
                        .bytes()
                        .any(|b| b <= 0x20 || b == 0x7f),
                "http-host-evasion.decoy-host must be a non-empty host without whitespace or control characters"
            );
        }
        Ok(())
    }

    pub fn active_mode(&self) -> Option<HttpHostEvasionMode> {
        self.enable.then_some(self.mode).flatten()
    }
}

#[derive(Clone, Debug, Default)]
pub struct TcpPipelineConfig {
    pub tls_server_name: Option<TlsServerNameType>,
    pub tls_record_split: TlsRecordClientHelloSplitOptions,
    pub http_crlf_prefix: bool,
    pub http_host_evasion: Option<HttpHostEvasionOptions>,
    pub tcp_split: TcpSplitOptions,
    pub tcp_oob: TcpOobOptions,
}

impl TcpPipelineConfig {
    pub fn active_http_host_evasion(&self) -> Option<&HttpHostEvasionOptions> {
        self.http_host_evasion
            .as_ref()
            .filter(|opts| opts.active_mode().is_some())
    }

    pub fn is_active(&self) -> bool {
        self.tls_server_name.is_some()
            || self.tls_record_split.enable
            || self.http_crlf_prefix
            || self.active_http_host_evasion().is_some()
            || self.tcp_split.enable
            || self.tcp_oob.enable
    }

    pub fn needs_nodelay(&self) -> bool {
        (self.tls_record_split.enable && self.tls_record_split.split_write)
            || self.tcp_split.enable
            || self.tcp_oob.enable
    }

    pub(crate) fn inspects_tls(&self) -> bool {
        self.tls_server_name.is_some()
            || self.tls_record_split.enable
            || self.tcp_split.uses_tls_layout()
            || self.tcp_oob.uses_tls_layout()
    }

    pub(crate) fn inspects_http(&self) -> bool {
        self.http_crlf_prefix
            || self.active_http_host_evasion().is_some()
            || self.tcp_split.uses_http_layout()
            || self.tcp_oob.uses_http_layout()
    }
}

#[derive(Clone, Debug, Default)]
pub struct QuicTransformConfig {
    pub reserved_bits: Option<QuicReservedBits>,
    pub crypto_split: QuicCryptoSplitOptions,
    pub bogus_frame: QuicCryptoBogusFrameOptions,
    pub dualsni: QuicDualSniOptions,
    pub sni_punycode_hex: QuicSniPunycodeHexOptions,
    pub ack_prefix: QuicAckPrefixOptions,
}

impl QuicTransformConfig {
    pub fn has_frame_transforms(&self) -> bool {
        self.crypto_split.enable
            || self.bogus_frame.enable
            || self.dualsni.enable
            || self.sni_punycode_hex.enable
            || self.ack_prefix.enable
    }

    pub fn is_active(&self) -> bool {
        self.reserved_bits.is_some() || self.has_frame_transforms()
    }
}

pub const MAX_SYN_BAIT_LEN: usize = 64;

fn default_syn_bait_length() -> usize {
    32
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SynBaitPayload {
    #[default]
    Tls,
    Random,
    Hex(Vec<u8>),
}

impl SynBaitPayload {
    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("tls") {
            return Ok(Self::Tls);
        }
        if s.eq_ignore_ascii_case("random") {
            return Ok(Self::Random);
        }
        if let Some(hex_part) = s
            .strip_prefix("hex:")
            .or_else(|| s.strip_prefix("HEX:"))
        {
            let hex = hex_part.trim();
            if hex.is_empty() {
                return Err("syn-bait.payload hex: must not be empty".to_owned());
            }
            if !hex.len().is_multiple_of(2) {
                return Err("syn-bait.payload hex: must have an even number of digits".to_owned());
            }
            let byte_len = hex.len() / 2;
            if byte_len > MAX_SYN_BAIT_LEN {
                return Err(format!(
                    "syn-bait.payload hex: decoded length {byte_len} exceeds {MAX_SYN_BAIT_LEN}"
                ));
            }
            let mut out = Vec::with_capacity(byte_len);
            for chunk in hex.as_bytes().chunks_exact(2) {
                let hi = (chunk[0] as char)
                    .to_digit(16)
                    .ok_or_else(|| "syn-bait.payload hex: contains non-hex digit".to_owned())?;
                let lo = (chunk[1] as char)
                    .to_digit(16)
                    .ok_or_else(|| "syn-bait.payload hex: contains non-hex digit".to_owned())?;
                out.push(((hi << 4) | lo) as u8);
            }
            return Ok(Self::Hex(out));
        }
        Err(format!(
            "syn-bait.payload '{raw}' must be 'tls', 'random', or 'hex:<even hex>'"
        ))
    }

    pub fn validate(&self) -> Result<()> {
        if let Self::Hex(bytes) = self {
            ensure!(
                (1..=MAX_SYN_BAIT_LEN).contains(&bytes.len()),
                "syn-bait.payload hex: decoded length must be between 1 and {MAX_SYN_BAIT_LEN}"
            );
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SynBaitPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_str(&raw).map_err(D::Error::custom)
    }
}

#[derive(Clone, Debug)]
pub struct SynBaitOptions {
    pub enable: bool,
    pub ebpf_iface: Option<String>,
    pub ebpf_object: Option<PathBuf>,
    pub payload: SynBaitPayload,
    pub length: usize,
    pub fail_open: bool,
}

impl Default for SynBaitOptions {
    fn default() -> Self {
        Self {
            enable: false,
            ebpf_iface: None,
            ebpf_object: None,
            payload: SynBaitPayload::default(),
            length: default_syn_bait_length(),
            fail_open: false,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct SynBaitMap {
    #[serde(default = "default_true")]
    enable: bool,
    #[serde(default)]
    ebpf_iface: Option<String>,
    #[serde(default)]
    ebpf_object: Option<PathBuf>,
    #[serde(default)]
    payload: SynBaitPayload,
    #[serde(default = "default_syn_bait_length")]
    length: usize,
    #[serde(default)]
    fail_open: bool,
}

impl Default for SynBaitMap {
    fn default() -> Self {
        Self {
            enable: true,
            ebpf_iface: None,
            ebpf_object: None,
            payload: SynBaitPayload::default(),
            length: default_syn_bait_length(),
            fail_open: false,
        }
    }
}

impl From<bool> for SynBaitOptions {
    fn from(enable: bool) -> Self {
        Self {
            enable,
            ..Self::default()
        }
    }
}

impl From<SynBaitMap> for SynBaitOptions {
    fn from(m: SynBaitMap) -> Self {
        Self {
            enable: m.enable,
            ebpf_iface: m.ebpf_iface,
            ebpf_object: m.ebpf_object,
            payload: m.payload,
            length: m.length,
            fail_open: m.fail_open,
        }
    }
}

impl<'de> Deserialize<'de> for SynBaitOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        deserialize_bool_or_struct::<D, Self, SynBaitMap>(deserializer)
    }
}

impl SynBaitOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_SYN_BAIT_LEN).contains(&self.length),
            "syn-bait.length must be between 1 and {MAX_SYN_BAIT_LEN}"
        );
        self.payload.validate()?;
        if let Some(iface) = self.ebpf_iface.as_deref() {
            calibox_transport::net::validate_interface_name(iface)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DirectLabOptions {
    #[serde(default, rename = "enable-tfo")]
    pub tfo: bool,
    #[serde(default, alias = "syn-balt", alias = "syndata")]
    pub syn_bait: SynBaitOptions,
    #[serde(default)]
    pub happy_eyeballs: HappyEyeballsOptions,
    /// `None` keeps the system default.
    #[serde(default, deserialize_with = "deserialize_tcp_congestion")]
    pub tcp_congestion: Option<TcpCongestion>,
    #[serde(default)]
    pub tls_server_name: Option<TlsServerNameOptions>,
    #[serde(default)]
    pub tls_record_clienthello_split: TlsRecordClientHelloSplitOptions,
    #[serde(default)]
    pub tcp_split: TcpSplitOptions,
    #[serde(default)]
    pub tcp_oob: TcpOobOptions,
    #[serde(default)]
    pub http_crlf_prefix: HttpCrlfPrefixOptions,
    #[serde(default)]
    pub http_host_evasion: Option<HttpHostEvasionOptions>,
    #[serde(default)]
    pub quic_reserved_bits: Option<QuicReservedBits>,
    #[serde(default)]
    pub quic_crypto_split: QuicCryptoSplitOptions,
    #[serde(default, alias = "quic-crypto-bongus-frame")]
    pub quic_crypto_bogus_frame: QuicCryptoBogusFrameOptions,
    #[serde(default, alias = "quic-dual-sni")]
    pub quic_dualsni: QuicDualSniOptions,
    #[serde(
        default,
        alias = "quic-punycode-hex",
        alias = "punycode-hex"
    )]
    pub quic_sni_punycode_hex: QuicSniPunycodeHexOptions,
    #[serde(default, alias = "quic-ack-perfix")]
    pub quic_ack_prefix: QuicAckPrefixOptions,
}

impl DirectLabOptions {
    pub fn validate(&self) -> Result<()> {
        if self.happy_eyeballs.enable {
            ensure!(
                (10..=5000).contains(&self.happy_eyeballs.try_delay_ms),
                "happy-eyeballs.try-delay-ms must be between 10 and 5000"
            );
            ensure!(
                (1..=8).contains(&self.happy_eyeballs.interleave),
                "happy-eyeballs.interleave must be between 1 and 8"
            );
            ensure!(
                (1..=16).contains(&self.happy_eyeballs.max_concurrent_try),
                "happy-eyeballs.max-concurrent-try must be between 1 and 16"
            );
        }
        if let Some(sni) = &self.tls_server_name {
            sni.validate()?;
        }
        self.tls_record_clienthello_split.validate()?;
        self.tcp_split.validate()?;
        self.tcp_oob.validate()?;
        if let Some(http) = &self.http_host_evasion {
            http.validate()?;
        }
        self.quic_crypto_split.validate()?;
        self.quic_crypto_bogus_frame.validate()?;
        self.quic_dualsni.validate()?;
        self.quic_ack_prefix.validate()?;
        self.syn_bait.validate()?;
        ensure!(
            !(self.syn_bait.enable && self.tfo),
            "syn-bait and enable-tfo are mutually exclusive"
        );
        ensure!(
            !(self.quic_crypto_split.enable && self.quic_crypto_bogus_frame.enable),
            "quic-crypto-split and quic-crypto-bogus-frame are mutually exclusive"
        );
        Ok(())
    }

    pub fn active_tls_server_name(&self) -> Option<TlsServerNameType> {
        self.tls_server_name
            .as_ref()
            .and_then(TlsServerNameOptions::active_type)
    }

    pub fn active_http_host_evasion(&self) -> Option<&HttpHostEvasionOptions> {
        self.http_host_evasion
            .as_ref()
            .filter(|opts| opts.active_mode().is_some())
    }

    pub fn tcp_pipeline_config(&self) -> TcpPipelineConfig {
        TcpPipelineConfig {
            tls_server_name: self.active_tls_server_name(),
            tls_record_split: self.tls_record_clienthello_split.clone(),
            http_crlf_prefix: self.http_crlf_prefix.enable,
            http_host_evasion: self.http_host_evasion.clone(),
            tcp_split: self.tcp_split.clone(),
            tcp_oob: self.tcp_oob.clone(),
        }
    }

    pub fn has_tcp_transforms(&self) -> bool {
        self.active_tls_server_name().is_some()
            || self.tls_record_clienthello_split.enable
            || self.http_crlf_prefix.enable
            || self.active_http_host_evasion().is_some()
            || self.tcp_split.enable
            || self.tcp_oob.enable
    }

    pub fn quic_transform_config(&self) -> QuicTransformConfig {
        QuicTransformConfig {
            reserved_bits: self.quic_reserved_bits,
            crypto_split: self.quic_crypto_split.clone(),
            bogus_frame: self.quic_crypto_bogus_frame.clone(),
            dualsni: self.quic_dualsni.clone(),
            sni_punycode_hex: self.quic_sni_punycode_hex.clone(),
            ack_prefix: self.quic_ack_prefix.clone(),
        }
    }

    pub fn has_udp_transforms(&self) -> bool {
        self.quic_reserved_bits.is_some()
            || self.quic_crypto_split.enable
            || self.quic_crypto_bogus_frame.enable
            || self.quic_dualsni.enable
            || self.quic_sni_punycode_hex.enable
            || self.quic_ack_prefix.enable
    }

    pub fn congestion(&self) -> Option<DirectLabCongestion> {
        self.tcp_congestion.clone().map(|cc| DirectLabCongestion {
            cc,
            scope: rand::random(),
        })
    }

    pub fn happy_eyeballs(&self) -> Option<HappyEyeballs> {
        self.happy_eyeballs.enable.then(|| HappyEyeballs {
            try_delay: Duration::from_millis(self.happy_eyeballs.try_delay_ms),
            prioritize_ipv6: self.happy_eyeballs.prioritize_ipv6,
            interleave: self.happy_eyeballs.interleave,
            max_concurrent_try: self.happy_eyeballs.max_concurrent_try,
        })
    }
}
