//! Unified `config.on-unprivileged` policy configuration and zero-dependency port formulas.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

/// Compiled arithmetic formula mapping a port `x` (alias `port`) to another port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortFormula {
    raw: String,
    expr: Expr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    Num(i64),
    Var,
    Neg(Box<Expr>),
    Bin {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Ternary {
        left: Box<Expr>,
        cmp: CmpOp,
        right: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

impl Expr {
    fn eval(&self, x: i64) -> Result<i64, String> {
        match self {
            Self::Num(n) => Ok(*n),
            Self::Var => Ok(x),
            Self::Neg(inner) => inner
                .eval(x)?
                .checked_neg()
                .ok_or_else(|| "port formula integer overflow".to_owned()),
            Self::Bin { op, left, right } => {
                let l = left.eval(x)?;
                let r = right.eval(x)?;
                match op {
                    BinOp::Add => l
                        .checked_add(r)
                        .ok_or_else(|| "port formula integer overflow".to_owned()),
                    BinOp::Sub => l
                        .checked_sub(r)
                        .ok_or_else(|| "port formula integer overflow".to_owned()),
                    BinOp::Mul => l
                        .checked_mul(r)
                        .ok_or_else(|| "port formula integer overflow".to_owned()),
                    BinOp::Div => {
                        if r == 0 {
                            Err("port formula division by zero".to_owned())
                        } else {
                            l.checked_div(r)
                                .ok_or_else(|| "port formula integer overflow".to_owned())
                        }
                    }
                    BinOp::Rem => {
                        if r == 0 {
                            Err("port formula modulo by zero".to_owned())
                        } else {
                            l.checked_rem(r)
                                .ok_or_else(|| "port formula integer overflow".to_owned())
                        }
                    }
                }
            }
            Self::Ternary {
                left,
                cmp,
                right,
                then_expr,
                else_expr,
            } => {
                let l = left.eval(x)?;
                let r = right.eval(x)?;
                let cond = match cmp {
                    CmpOp::Lt => l < r,
                    CmpOp::Le => l <= r,
                    CmpOp::Gt => l > r,
                    CmpOp::Ge => l >= r,
                    CmpOp::Eq => l == r,
                    CmpOp::Ne => l != r,
                };
                if cond {
                    then_expr.eval(x)
                } else {
                    else_expr.eval(x)
                }
            }
        }
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn eat_str(&mut self, s: &str) -> bool {
        self.skip_ws();
        if self.src[self.pos..].starts_with(s.as_bytes()) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn parse_full(mut self) -> Result<Expr, String> {
        let expr = self.parse_ternary()?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(format!(
                "unexpected trailing token in port formula at offset {}",
                self.pos
            ));
        }
        Ok(expr)
    }

    fn parse_ternary(&mut self) -> Result<Expr, String> {
        let left = self.parse_add()?;
        let cmp = if self.eat_str("<=") {
            Some(CmpOp::Le)
        } else if self.eat_str(">=") {
            Some(CmpOp::Ge)
        } else if self.eat_str("==") {
            Some(CmpOp::Eq)
        } else if self.eat_str("!=") {
            Some(CmpOp::Ne)
        } else if self.eat(b'<') {
            Some(CmpOp::Lt)
        } else if self.eat(b'>') {
            Some(CmpOp::Gt)
        } else {
            None
        };
        let Some(cmp) = cmp else {
            return Ok(left);
        };
        let right = self.parse_add()?;
        if !self.eat(b'?') {
            return Err("expected '?' after comparison in port formula".to_owned());
        }
        let then_expr = self.parse_ternary()?;
        if !self.eat(b':') {
            return Err("expected ':' in ternary port formula".to_owned());
        }
        let else_expr = self.parse_ternary()?;
        Ok(Expr::Ternary {
            left: Box::new(left),
            cmp,
            right: Box::new(right),
            then_expr: Box::new(then_expr),
            else_expr: Box::new(else_expr),
        })
    }

    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_mul()?;
        loop {
            if self.eat(b'+') {
                let right = self.parse_mul()?;
                expr = Expr::Bin {
                    op: BinOp::Add,
                    left: Box::new(expr),
                    right: Box::new(right),
                };
            } else if self.eat(b'-') {
                let right = self.parse_mul()?;
                expr = Expr::Bin {
                    op: BinOp::Sub,
                    left: Box::new(expr),
                    right: Box::new(right),
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_unary()?;
        loop {
            if self.eat(b'*') {
                let right = self.parse_unary()?;
                expr = Expr::Bin {
                    op: BinOp::Mul,
                    left: Box::new(expr),
                    right: Box::new(right),
                };
            } else if self.eat(b'/') {
                let right = self.parse_unary()?;
                expr = Expr::Bin {
                    op: BinOp::Div,
                    left: Box::new(expr),
                    right: Box::new(right),
                };
            } else if self.eat(b'%') {
                let right = self.parse_unary()?;
                expr = Expr::Bin {
                    op: BinOp::Rem,
                    left: Box::new(expr),
                    right: Box::new(right),
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        if self.eat(b'+') {
            self.parse_unary()
        } else if self.eat(b'-') {
            Ok(Expr::Neg(Box::new(self.parse_unary()?)))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        self.skip_ws();
        if self.eat(b'(') {
            let inner = self.parse_ternary()?;
            if !self.eat(b')') {
                return Err("unclosed '(' in port formula".to_owned());
            }
            return Ok(inner);
        }
        if self.pos >= self.src.len() {
            return Err("unexpected end of port formula".to_owned());
        }
        let b = self.src[self.pos];
        if b.is_ascii_digit() {
            let start = self.pos;
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            let num_str = std::str::from_utf8(&self.src[start..self.pos])
                .map_err(|_| "invalid number in port formula".to_owned())?;
            let val = num_str
                .parse::<i64>()
                .map_err(|_| format!("integer out of range in port formula: '{num_str}'"))?;
            return Ok(Expr::Num(val));
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = self.pos;
            while self.pos < self.src.len()
                && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
            {
                self.pos += 1;
            }
            let ident = std::str::from_utf8(&self.src[start..self.pos])
                .map_err(|_| "invalid identifier in port formula".to_owned())?;
            return match ident {
                "x" | "port" => Ok(Expr::Var),
                other => Err(format!(
                    "unknown identifier '{other}' in port formula (expected 'x' or 'port')"
                )),
            };
        }
        Err(format!(
            "unexpected character '{}' in port formula at offset {}",
            b as char, self.pos
        ))
    }
}

impl PortFormula {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("port formula must not be empty".to_owned());
        }
        let expr = Parser::new(trimmed).parse_full()?;
        Ok(Self {
            raw: trimmed.to_owned(),
            expr,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Evaluate the formula for a port, requiring the result to fall in `1..=65535`.
    pub fn eval_port(&self, port: u16) -> Result<u16, String> {
        let value = self.expr.eval(i64::from(port))?;
        if !(1..=65535).contains(&value) {
            return Err(format!(
                "port formula '{}' mapped port {port} to out-of-range value {value} (expected 1..=65535)",
                self.raw
            ));
        }
        Ok(value as u16)
    }

    /// Evaluate the formula for a privileged port, requiring the result to fall in `1024..=65535`.
    pub fn eval_unprivileged(&self, port: u16) -> Result<u16, String> {
        let value = self.expr.eval(i64::from(port))?;
        if !(1024..=65535).contains(&value) {
            return Err(format!(
                "port formula '{}' mapped port {port} to {value}, which is not an unprivileged port (expected 1024..=65535)",
                self.raw
            ));
        }
        Ok(value as u16)
    }
}

impl Serialize for PortFormula {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for PortFormula {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = PortFormula;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a port formula string (e.g. 'x + 10000') or integer port")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                PortFormula::parse(v).map_err(E::custom)
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                PortFormula::parse(&v).map_err(E::custom)
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                PortFormula::parse(&v.to_string()).map_err(E::custom)
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                PortFormula::parse(&v.to_string()).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnprivilegedDefault {
    #[default]
    Error,
    Degrade,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PortConflictPolicy {
    #[default]
    Error,
    Skip,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum PrivilegedPortPolicy {
    Error,
    Skip,
    Remap {
        overrides: BTreeMap<u16, u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        formula: Option<PortFormula>,
        on_conflict: PortConflictPolicy,
    },
}

impl PrivilegedPortPolicy {
    pub fn default_degrade() -> Self {
        let overrides = BTreeMap::from([(53, 1053), (80, 8080), (443, 8443)]);
        Self::Remap {
            overrides,
            formula: Some(PortFormula::parse("x + 10000").expect("valid default formula")),
            on_conflict: PortConflictPolicy::Error,
        }
    }
}

impl<'de> Deserialize<'de> for PrivilegedPortPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "kebab-case")]
        struct RemapObj {
            #[serde(default)]
            overrides: BTreeMap<u16, u16>,
            #[serde(default)]
            formula: Option<PortFormula>,
            #[serde(default)]
            on_conflict: PortConflictPolicy,
        }

        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(s) => {
                let t = s.trim();
                match t {
                    "error" => Ok(Self::Error),
                    "skip" => Ok(Self::Skip),
                    _ => {
                        let formula = PortFormula::parse(t).map_err(D::Error::custom)?;
                        Ok(Self::Remap {
                            overrides: BTreeMap::new(),
                            formula: Some(formula),
                            on_conflict: PortConflictPolicy::Error,
                        })
                    }
                }
            }
            serde_json::Value::Object(_) => {
                let obj: RemapObj = serde_json::from_value(value).map_err(D::Error::custom)?;
                for (&from, &to) in &obj.overrides {
                    if to < 1024 {
                        return Err(D::Error::custom(format!(
                            "privileged-port override {from} -> {to} must map to an unprivileged port (>= 1024)"
                        )));
                    }
                }
                if obj.overrides.is_empty() && obj.formula.is_none() {
                    return Err(D::Error::custom(
                        "privileged-port object must specify at least one of 'overrides' or 'formula'",
                    ));
                }
                Ok(Self::Remap {
                    overrides: obj.overrides,
                    formula: obj.formula,
                    on_conflict: obj.on_conflict,
                })
            }
            _ => Err(D::Error::custom(
                "privileged-port must be 'error', 'skip', a formula string like 'x + 10000', or a { overrides, formula, on-conflict } object",
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdtpFtcpAction {
    Error,
    FallbackUdp,
    FallbackTcp,
    Disable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct AdtpFtcpPolicy {
    pub action: AdtpFtcpAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<PortFormula>,
}

impl AdtpFtcpPolicy {
    pub const fn error() -> Self {
        Self {
            action: AdtpFtcpAction::Error,
            port: None,
        }
    }

    pub const fn fallback_udp() -> Self {
        Self {
            action: AdtpFtcpAction::FallbackUdp,
            port: None,
        }
    }

    pub const fn fallback_tcp() -> Self {
        Self {
            action: AdtpFtcpAction::FallbackTcp,
            port: None,
        }
    }

    pub const fn disable() -> Self {
        Self {
            action: AdtpFtcpAction::Disable,
            port: None,
        }
    }
}

impl<'de> Deserialize<'de> for AdtpFtcpPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "kebab-case")]
        struct PolicyObj {
            action: AdtpFtcpAction,
            #[serde(default)]
            port: Option<PortFormula>,
        }

        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(s) => {
                let action: AdtpFtcpAction = serde_json::from_value(serde_json::Value::String(s))
                    .map_err(D::Error::custom)?;
                Ok(Self { action, port: None })
            }
            serde_json::Value::Object(_) => {
                let obj: PolicyObj = serde_json::from_value(value).map_err(D::Error::custom)?;
                if obj.port.is_some()
                    && matches!(obj.action, AdtpFtcpAction::Error | AdtpFtcpAction::Disable)
                {
                    return Err(D::Error::custom(
                        "adtp-ftcp 'port' formula is only valid with 'fallback-udp' or 'fallback-tcp'",
                    ));
                }
                Ok(Self {
                    action: obj.action,
                    port: obj.port,
                })
            }
            _ => Err(D::Error::custom(
                "adtp-ftcp policy must be 'error', 'fallback-udp', 'fallback-tcp', 'disable', or { action, port }",
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunPrivilegePolicy {
    #[default]
    Error,
    StripRoute,
    Disable,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TproxyPrivilegePolicy {
    #[default]
    Error,
    Skip,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SocketBindPrivilegePolicy {
    #[default]
    Error,
    Ignore,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IcmpPrivilegePolicy {
    #[default]
    Error,
    Local,
    Blackhole,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcpCcPrivilegePolicy {
    #[default]
    Error,
    KernelDefault,
}

/// Unified policy block under `config.on-unprivileged`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct OnUnprivilegedConfig {
    pub default: UnprivilegedDefault,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileged_port: Option<PrivilegedPortPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adtp_ftcp: Option<AdtpFtcpPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adtp_ftcp_driver: Option<AdtpFtcpPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adtp_ftcp_tun: Option<AdtpFtcpPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adtp_ftcp_raw: Option<AdtpFtcpPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun: Option<TunPrivilegePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tproxy: Option<TproxyPrivilegePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_bind: Option<SocketBindPrivilegePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp: Option<IcmpPrivilegePolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_cc: Option<TcpCcPrivilegePolicy>,
}

impl OnUnprivilegedConfig {
    pub const fn degrade() -> Self {
        Self {
            default: UnprivilegedDefault::Degrade,
            privileged_port: None,
            adtp_ftcp: None,
            adtp_ftcp_driver: None,
            adtp_ftcp_tun: None,
            adtp_ftcp_raw: None,
            tun: None,
            tproxy: None,
            socket_bind: None,
            icmp: None,
            tcp_cc: None,
        }
    }

    pub fn resolve(&self) -> ResolvedOnUnprivileged {
        let is_degrade = self.default == UnprivilegedDefault::Degrade;
        let default_ftcp = if is_degrade {
            AdtpFtcpPolicy::fallback_udp()
        } else {
            AdtpFtcpPolicy::error()
        };
        let shared_ftcp = self.adtp_ftcp.clone().unwrap_or(default_ftcp);
        ResolvedOnUnprivileged {
            default: self.default,
            privileged_port: self.privileged_port.clone().unwrap_or_else(|| {
                if is_degrade {
                    PrivilegedPortPolicy::default_degrade()
                } else {
                    PrivilegedPortPolicy::Error
                }
            }),
            adtp_ftcp_driver: self
                .adtp_ftcp_driver
                .clone()
                .unwrap_or_else(|| shared_ftcp.clone()),
            adtp_ftcp_tun: self
                .adtp_ftcp_tun
                .clone()
                .unwrap_or_else(|| shared_ftcp.clone()),
            adtp_ftcp_raw: self.adtp_ftcp_raw.clone().unwrap_or(shared_ftcp),
            tun: self.tun.unwrap_or(if is_degrade {
                TunPrivilegePolicy::Disable
            } else {
                TunPrivilegePolicy::Error
            }),
            tproxy: self.tproxy.unwrap_or(if is_degrade {
                TproxyPrivilegePolicy::Skip
            } else {
                TproxyPrivilegePolicy::Error
            }),
            socket_bind: self.socket_bind.unwrap_or(if is_degrade {
                SocketBindPrivilegePolicy::Ignore
            } else {
                SocketBindPrivilegePolicy::Error
            }),
            icmp: self.icmp.unwrap_or(if is_degrade {
                IcmpPrivilegePolicy::Local
            } else {
                IcmpPrivilegePolicy::Error
            }),
            tcp_cc: self.tcp_cc.unwrap_or(if is_degrade {
                TcpCcPrivilegePolicy::KernelDefault
            } else {
                TcpCcPrivilegePolicy::Error
            }),
        }
    }
}

impl<'de> Deserialize<'de> for OnUnprivilegedConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Default, Deserialize)]
        #[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
        struct FullObj {
            default: UnprivilegedDefault,
            privileged_port: Option<PrivilegedPortPolicy>,
            adtp_ftcp: Option<AdtpFtcpPolicy>,
            adtp_ftcp_driver: Option<AdtpFtcpPolicy>,
            adtp_ftcp_tun: Option<AdtpFtcpPolicy>,
            adtp_ftcp_raw: Option<AdtpFtcpPolicy>,
            tun: Option<TunPrivilegePolicy>,
            tproxy: Option<TproxyPrivilegePolicy>,
            socket_bind: Option<SocketBindPrivilegePolicy>,
            icmp: Option<IcmpPrivilegePolicy>,
            tcp_cc: Option<TcpCcPrivilegePolicy>,
        }

        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(s) => match s.trim() {
                "error" => Ok(Self::default()),
                "degrade" => Ok(Self::degrade()),
                other => Err(D::Error::custom(format!(
                    "invalid config.on-unprivileged '{other}' (expected 'error', 'degrade', or an object)"
                ))),
            },
            serde_json::Value::Object(_) => {
                let obj: FullObj = serde_json::from_value(value).map_err(D::Error::custom)?;
                Ok(Self {
                    default: obj.default,
                    privileged_port: obj.privileged_port,
                    adtp_ftcp: obj.adtp_ftcp,
                    adtp_ftcp_driver: obj.adtp_ftcp_driver,
                    adtp_ftcp_tun: obj.adtp_ftcp_tun,
                    adtp_ftcp_raw: obj.adtp_ftcp_raw,
                    tun: obj.tun,
                    tproxy: obj.tproxy,
                    socket_bind: obj.socket_bind,
                    icmp: obj.icmp,
                    tcp_cc: obj.tcp_cc,
                })
            }
            _ => Err(D::Error::custom(
                "config.on-unprivileged must be 'error', 'degrade', or an object",
            )),
        }
    }
}

/// Fully resolved `config.on-unprivileged` policy exposed via `GET /configs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ResolvedOnUnprivileged {
    pub default: UnprivilegedDefault,
    pub privileged_port: PrivilegedPortPolicy,
    pub adtp_ftcp_driver: AdtpFtcpPolicy,
    pub adtp_ftcp_tun: AdtpFtcpPolicy,
    pub adtp_ftcp_raw: AdtpFtcpPolicy,
    pub tun: TunPrivilegePolicy,
    pub tproxy: TproxyPrivilegePolicy,
    pub socket_bind: SocketBindPrivilegePolicy,
    pub icmp: IcmpPrivilegePolicy,
    pub tcp_cc: TcpCcPrivilegePolicy,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn port_formula_parses_evaluates_and_validates() {
        let f = PortFormula::parse("x + 1000").unwrap();
        assert_eq!(f.eval_unprivileged(80).unwrap(), 1080);
        assert!(f.eval_unprivileged(20).is_err());
        assert_eq!(f.eval_port(20).unwrap(), 1020);

        let f2 = PortFormula::parse("port < 100 ? port + 10000 : port + 1000").unwrap();
        assert_eq!(f2.eval_unprivileged(53).unwrap(), 10053);
        assert_eq!(f2.eval_unprivileged(443).unwrap(), 1443);

        let f3 = PortFormula::parse("(x * 2 + 10) % 50000 + 2000").unwrap();
        assert_eq!(f3.eval_unprivileged(443).unwrap(), 2896);

        let div0 = PortFormula::parse("10000 / (x - 80)").unwrap();
        assert!(div0.eval_port(80).is_err());

        assert!(PortFormula::parse("").is_err());
        assert!(PortFormula::parse("y + 1").is_err());
        assert!(PortFormula::parse("x + (1").is_err());
        assert!(PortFormula::parse("x < 10 ? 2000").is_err());
    }

    #[test]
    fn on_unprivileged_deserializes_shorthand_and_full_object() {
        let err_cfg: OnUnprivilegedConfig = serde_json::from_value(json!("error")).unwrap();
        let resolved = err_cfg.resolve();
        assert_eq!(resolved.default, UnprivilegedDefault::Error);
        assert_eq!(resolved.privileged_port, PrivilegedPortPolicy::Error);
        assert_eq!(resolved.adtp_ftcp_driver, AdtpFtcpPolicy::error());
        assert_eq!(resolved.tun, TunPrivilegePolicy::Error);

        let deg_cfg: OnUnprivilegedConfig = serde_json::from_value(json!("degrade")).unwrap();
        let resolved_deg = deg_cfg.resolve();
        assert_eq!(resolved_deg.default, UnprivilegedDefault::Degrade);
        assert_eq!(
            resolved_deg.adtp_ftcp_driver,
            AdtpFtcpPolicy::fallback_udp()
        );
        assert_eq!(resolved_deg.adtp_ftcp_tun, AdtpFtcpPolicy::fallback_udp());
        assert_eq!(resolved_deg.adtp_ftcp_raw, AdtpFtcpPolicy::fallback_udp());
        assert_eq!(resolved_deg.tun, TunPrivilegePolicy::Disable);
        assert_eq!(resolved_deg.tproxy, TproxyPrivilegePolicy::Skip);
        assert_eq!(resolved_deg.socket_bind, SocketBindPrivilegePolicy::Ignore);
        assert_eq!(resolved_deg.icmp, IcmpPrivilegePolicy::Local);
        assert_eq!(resolved_deg.tcp_cc, TcpCcPrivilegePolicy::KernelDefault);

        let custom: OnUnprivilegedConfig = serde_json::from_value(json!({
            "default": "error",
            "privileged-port": "x + 10000",
            "adtp-ftcp": "fallback-udp",
            "adtp-ftcp-driver": {
                "action": "fallback-tcp",
                "port": "x + 1000"
            },
            "adtp-ftcp-raw": "disable",
            "tun": "strip-route",
            "tproxy": "skip"
        }))
        .unwrap();
        let rc = custom.resolve();
        assert_eq!(rc.adtp_ftcp_tun, AdtpFtcpPolicy::fallback_udp());
        assert_eq!(rc.adtp_ftcp_driver.action, AdtpFtcpAction::FallbackTcp);
        assert_eq!(rc.adtp_ftcp_raw.action, AdtpFtcpAction::Disable);
        assert_eq!(
            rc.adtp_ftcp_driver
                .port
                .as_ref()
                .unwrap()
                .eval_port(443)
                .unwrap(),
            1443
        );
        assert_eq!(rc.tun, TunPrivilegePolicy::StripRoute);
        assert_eq!(rc.tproxy, TproxyPrivilegePolicy::Skip);
        assert_eq!(rc.socket_bind, SocketBindPrivilegePolicy::Error);

        assert!(
            serde_json::from_value::<OnUnprivilegedConfig>(json!({
                "adtp-ftcp-driver": { "action": "error", "port": "x + 1000" }
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<OnUnprivilegedConfig>(json!({
                "privileged-port": { "overrides": { "80": 81 } }
            }))
            .is_err()
        );
    }
}
