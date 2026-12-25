use anyhow::{Context, Result, bail, ensure};
use std::fmt;

/// Bytes per second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate(u64);

impl Rate {
    const MIN: u64 = 1024;
    const MAX: u64 = 1 << 40;

    pub fn bytes_per_sec(self) -> u64 {
        self.0
    }

    /// Parse `100MiB`, `100MB`, `100Mbps`, `1.5Gbit`, with an optional `/s` or `s` suffix
    /// on byte units. An upper-case `B` means bytes, `bps` and `bit` mean bits.
    pub fn parse(raw: &str) -> Result<Self> {
        let (rate, rest) = Self::split(raw.trim())?;
        ensure!(rest.is_empty(), "unexpected {rest:?} after rate");
        Ok(rate)
    }

    /// Parse a leading rate and return what follows its unit.
    fn split(raw: &str) -> Result<(Self, &str)> {
        let (value, rest) = number(raw)?;
        let end = rest
            .find(|c: char| !c.is_ascii_alphabetic() && c != '/')
            .unwrap_or(rest.len());
        let (unit, rest) = rest.split_at(end);
        let bytes = value
            * unit_bytes(unit)
                .with_context(|| format!("invalid rate unit {unit:?}: use e.g. MiB, MB or Mbps"))?;
        ensure!(
            bytes >= Self::MIN as f64 && bytes <= Self::MAX as f64,
            "rate must be between 1KiB/s and 1TiB/s"
        );
        Ok((Self(bytes as u64), rest))
    }
}

/// Bytes in one unit.
fn unit_bytes(unit: &str) -> Option<f64> {
    let (prefix, tail) = match unit.chars().next()?.to_ascii_uppercase() {
        'K' => (1, &unit[1..]),
        'M' => (2, &unit[1..]),
        'G' => (3, &unit[1..]),
        'T' => (4, &unit[1..]),
        _ => (0, unit),
    };
    let (base, tail) = match tail.strip_prefix(['i', 'I']) {
        Some(tail) if prefix > 0 => (1024f64, tail),
        _ => (1000f64, tail),
    };
    let size = match tail {
        "B" | "Bs" | "B/s" | "Bps" => 1.0,
        "bps" | "bit" | "bits" | "bit/s" => 0.125,
        _ => return None,
    };
    Some(base.powi(prefix) * size)
}

fn number(raw: &str) -> Result<(f64, &str)> {
    let end = raw
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(raw.len());
    let (value, rest) = raw.split_at(end);
    let value = value
        .parse()
        .ok()
        .with_context(|| format!("expected a number in {raw:?}"))?;
    Ok((value, rest))
}

/// A token bucket holding `burst` seconds worth of `rate`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limit {
    pub rate: Rate,
    pub burst: f64,
}

/// QoS attached to one route rule: `p100:l100MiB2`.
///
/// - `p<weight>`: share of the bandwidth relative to the other busy rules.
/// - `l<rate>[seconds]`: rate limit per direction, with a bucket of that many seconds (1).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RuleQos {
    pub weight: Option<u32>,
    pub limit: Option<Limit>,
}

impl RuleQos {
    pub fn parse(raw: &str) -> Result<Self> {
        let mut qos = Self::default();
        for part in raw.split(':').map(str::trim) {
            match part.as_bytes().first() {
                Some(b'p' | b'P') => {
                    ensure!(qos.weight.is_none(), "duplicate weight in QoS {raw:?}");
                    qos.weight = Some(parse_weight(&part[1..])?);
                }
                Some(b'l' | b'L') => {
                    ensure!(qos.limit.is_none(), "duplicate limit in QoS {raw:?}");
                    qos.limit = Some(parse_limit(&part[1..])?);
                }
                _ => bail!("invalid QoS {raw:?}: expected e.g. p100, l100MiB2 or p100:l100MiB2"),
            }
        }
        Ok(qos)
    }

    /// Whether a rule option is meant as QoS, so that its errors can be reported as such.
    pub fn looks_like(raw: &str) -> bool {
        let mut chars = raw.chars();
        matches!(chars.next(), Some('p' | 'P' | 'l' | 'L'))
            && chars.next().is_some_and(|c| c.is_ascii_digit())
    }
}

pub(crate) fn parse_weight(raw: &str) -> Result<u32> {
    raw.parse()
        .ok()
        .filter(|weight| (1..=10_000).contains(weight))
        .with_context(|| format!("invalid QoS weight {raw:?}: expected 1 to 10000"))
}

fn parse_limit(raw: &str) -> Result<Limit> {
    let (rate, rest) = Rate::split(raw)?;
    let burst = if rest.is_empty() {
        1.0
    } else {
        let (burst, tail) = number(rest)?;
        ensure!(
            matches!(tail, "" | "s"),
            "unexpected {tail:?} after QoS bucket seconds"
        );
        burst
    };
    ensure!(
        (0.1..=60.0).contains(&burst),
        "QoS bucket must hold 0.1 to 60 seconds"
    );
    Ok(Limit { rate, burst })
}

impl fmt::Display for RuleQos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(weight) = self.weight {
            write!(f, "p{weight}")?;
        }
        if let Some(limit) = self.limit {
            let separator = if self.weight.is_some() { ":" } else { "" };
            write!(f, "{separator}l{}B{}", limit.rate.0, limit.burst)?;
        }
        Ok(())
    }
}

/// QoS of one rule together with the identity its flows share a class by.
#[derive(Clone, Debug, PartialEq)]
pub struct RuleTag {
    pub qos: RuleQos,
    pub(crate) key: Box<str>,
}

impl RuleTag {
    pub fn new(qos: RuleQos, kind: &str, payload: &str, target: &str) -> Self {
        let key = format!("{kind},{payload},{target},{qos}").into();
        Self { qos, key }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        for (raw, bytes) in [
            ("100MiB", 100 << 20),
            ("100MiBs", 100 << 20),
            ("100MiB/s", 100 << 20),
            ("100MB", 100_000_000),
            ("100MBps", 100_000_000),
            ("100Mbps", 12_500_000),
            ("100mbps", 12_500_000),
            ("1.5Gbit", 187_500_000),
            ("8Kibps", 1024),
            ("4096B", 4096),
        ] {
            assert_eq!(Rate::parse(raw).unwrap().0, bytes, "{raw}");
        }
        for raw in [
            "", "100", "MiB", "100Mb", "100mib", "1.2.3MB", "10B", "9999TiB", "5MB2",
        ] {
            assert!(Rate::parse(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn rule_specs() {
        let qos = RuleQos::parse("p100:l100MiB2").unwrap();
        assert_eq!(qos.weight, Some(100));
        let limit = qos.limit.unwrap();
        assert_eq!((limit.rate.0, limit.burst), (100 << 20, 2.0));
        assert_eq!(RuleQos::parse(&qos.to_string()).unwrap(), qos);

        assert_eq!(
            RuleQos::parse("l10Mbps0.5s").unwrap().limit.unwrap().burst,
            0.5
        );
        assert_eq!(RuleQos::parse("l10Mbps").unwrap().limit.unwrap().burst, 1.0);
        assert_eq!(RuleQos::parse("l10MB:p5").unwrap().weight, Some(5));
        for raw in [
            "",
            "p",
            "p0",
            "p10001",
            "p1:p2",
            "l5",
            "l5MB:l6MB",
            "l5MB0",
            "l5MB61",
            "x1",
            "p1:",
            "p1:l5MB2x",
        ] {
            assert!(RuleQos::parse(raw).is_err(), "{raw}");
        }
    }
}
