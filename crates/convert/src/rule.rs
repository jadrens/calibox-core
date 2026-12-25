//! Route conditions shared by the Xray and sing-box front ends.

/// A condition that is rendered as one or more Clash rules.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// Matches everything.
    Any,
    Atom {
        kind: &'static str,
        value: String,
    },
    /// Matches the destination IP, so it may need a DNS lookup for domain destinations.
    Ip {
        kind: &'static str,
        value: String,
    },
    All(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
}

impl Expr {
    /// `None` when the value cannot be written in the comma-separated rule syntax.
    pub fn atom(kind: &'static str, value: impl Into<String>) -> Option<Self> {
        let value = clean(kind, value.into())?;
        Some(Self::Atom { kind, value })
    }

    pub fn ip(kind: &'static str, value: impl Into<String>) -> Option<Self> {
        let value = clean(kind, value.into())?;
        Some(Self::Ip { kind, value })
    }

    pub fn all(items: Vec<Self>) -> Self {
        let mut items: Vec<_> = items.into_iter().filter(|e| *e != Self::Any).collect();
        match items.len() {
            0 => Self::Any,
            1 => items.remove(0),
            _ => Self::All(items),
        }
    }

    /// `items` must not be empty.
    pub fn any_of(mut items: Vec<Self>) -> Self {
        if items.contains(&Self::Any) {
            return Self::Any;
        }
        if items.len() == 1 {
            items.remove(0)
        } else {
            Self::Or(items)
        }
    }

    pub fn needs_ip(&self) -> bool {
        match self {
            Self::Ip { .. } => true,
            Self::Any | Self::Atom { .. } => false,
            Self::All(items) | Self::Or(items) => items.iter().any(Self::needs_ip),
            Self::Not(item) => item.needs_ip(),
        }
    }

    /// The Clash rules sending this condition to `target`.
    pub fn rules(&self, target: &str, resolve: bool) -> Vec<String> {
        match self {
            Self::Any => vec![format!("MATCH,{target}")],
            Self::Or(items) => items
                .iter()
                .flat_map(|e| e.rules(target, resolve))
                .collect(),
            Self::Ip { kind, value } if !resolve => {
                vec![format!("{kind},{value},{target},no-resolve")]
            }
            _ => vec![format!("{},{target}", self.condition(resolve))],
        }
    }

    fn condition(&self, resolve: bool) -> String {
        let group = |items: &[Self]| {
            items
                .iter()
                .map(|e| format!("({})", e.condition(resolve)))
                .collect::<Vec<_>>()
                .join(",")
        };
        match self {
            // No rule type matches everything inside a logical rule, but this does.
            Self::Any => "DST-PORT,0-65535".to_owned(),
            Self::Atom { kind, value } => format!("{kind},{value}"),
            Self::Ip { kind, value } if resolve => format!("{kind},{value}"),
            Self::Ip { kind, value } => format!("{kind},{value},no-resolve"),
            Self::All(items) => format!("AND,({})", group(items)),
            Self::Or(items) => format!("OR,({})", group(items)),
            Self::Not(item) => format!("NOT,(({}))", item.condition(resolve)),
        }
    }
}

fn clean(kind: &str, value: String) -> Option<String> {
    let value = value.trim();
    let bad: &[char] = if kind.ends_with("-REGEX") {
        &['\n', '\r']
    } else {
        &[',', '(', ')', '\n', '\r']
    };
    (!value.is_empty() && !value.contains(bad)).then(|| value.to_owned())
}

/// Ports as written by Xray (`53,1000-2000`) or sing-box (`1000:2000`, `:3000`, `4000:`).
pub fn ports(items: &[String]) -> Option<String> {
    let mut out = Vec::new();
    for item in items.iter().flat_map(|s| s.split(',')).map(str::trim) {
        if item.is_empty() {
            continue;
        }
        let (start, end) = match item.split_once([':', '-']) {
            Some((a, b)) => (
                if a.is_empty() { "0" } else { a },
                if b.is_empty() { "65535" } else { b },
            ),
            None => (item, item),
        };
        let start: u16 = start.trim().parse().ok()?;
        let end: u16 = end.trim().parse().ok()?;
        if start > end {
            return None;
        }
        out.push(if start == end {
            start.to_string()
        } else {
            format!("{start}-{end}")
        });
    }
    (!out.is_empty()).then(|| out.join("/"))
}

/// An IP or CIDR in CIDR form.
pub fn cidr(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (ip, prefix) = match raw.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix.parse::<u8>().ok()?)),
        None => (raw, None),
    };
    let ip: std::net::IpAddr = ip.trim_matches(['[', ']']).parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = prefix.unwrap_or(max);
    (prefix <= max).then(|| format!("{ip}/{prefix}"))
}

/// `private` is built into the core as `LAN` and then needs no GeoIP file.
pub fn geoip(code: &str) -> String {
    match code.to_ascii_lowercase().as_str() {
        "private" => "LAN".to_owned(),
        "!private" => "!LAN".to_owned(),
        other => other.to_owned(),
    }
}

/// The `NETWORK` condition for a list such as `tcp,udp`.
pub fn network(items: &[String]) -> Option<Expr> {
    let mut names: Vec<String> = items
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    names.sort();
    names.dedup();
    if names
        .iter()
        .any(|n| !matches!(n.as_str(), "TCP" | "UDP" | "ICMP"))
        || names.is_empty()
    {
        return None;
    }
    if names.len() >= 2 && names[names.len() - 2..] == ["TCP", "UDP"] {
        return Some(Expr::Any);
    }
    let atoms = names.into_iter().filter_map(|n| Expr::atom("NETWORK", n));
    Some(Expr::any_of(atoms.collect()))
}
