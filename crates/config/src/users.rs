use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

type Options = Map<String, Value>;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct User {
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_id")]
    pub id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_limit")]
    pub traffic_limit: Option<u64>,
    #[serde(default, deserialize_with = "credential")]
    username: Option<String>,
    #[serde(default, deserialize_with = "credential")]
    password: Option<String>,
    #[serde(default, deserialize_with = "credential")]
    short_password: Option<String>,
    #[serde(default, deserialize_with = "credential")]
    uuid: Option<String>,
    #[serde(default, deserialize_with = "credential")]
    short_id: Option<String>,
    #[serde(default, deserialize_with = "credential")]
    sudoku_key: Option<String>,
    #[serde(default, deserialize_with = "credential")]
    sudoku_credential: Option<String>,
}

// Default type errors can include the offending value.
fn credential<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d)
        .map(Some)
        .map_err(|_| de::Error::custom("expected a credential string"))
}

fn parse_id(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        _ => value.as_u64().map(|id| id.to_string()),
    }
}

fn deserialize_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    parse_id(&Value::deserialize(d)?)
        .map(Some)
        .ok_or_else(|| de::Error::custom("expected a string or a non-negative integer id"))
}

fn parse_traffic_limit(input: &str) -> std::result::Result<u64, &'static str> {
    let s = input.trim();
    if s.is_empty() {
        return Err("traffic-limit must not be empty");
    }
    if s.starts_with('-') {
        return Err("traffic-limit must be positive");
    }
    let num_end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(num_end);
    if num_part.is_empty() {
        return Err("invalid traffic-limit number");
    }
    let (int_str, frac_str) = match num_part.split_once('.') {
        Some((i, f)) => {
            if i.is_empty() || f.is_empty() || f.contains('.') {
                return Err("invalid traffic-limit decimal number");
            }
            (i, f.trim_end_matches('0'))
        }
        None => (num_part, ""),
    };
    let unit = unit_part.trim();
    let mul: u128 = if unit.is_empty() || unit.eq_ignore_ascii_case("b") {
        1
    } else if unit.eq_ignore_ascii_case("kb") {
        1_000
    } else if unit.eq_ignore_ascii_case("mb") {
        1_000_000
    } else if unit.eq_ignore_ascii_case("gb") {
        1_000_000_000
    } else if unit.eq_ignore_ascii_case("tb") {
        1_000_000_000_000
    } else if unit.eq_ignore_ascii_case("pb") {
        1_000_000_000_000_000
    } else if unit.eq_ignore_ascii_case("k") || unit.eq_ignore_ascii_case("kib") {
        1024
    } else if unit.eq_ignore_ascii_case("m") || unit.eq_ignore_ascii_case("mib") {
        1024u128.pow(2)
    } else if unit.eq_ignore_ascii_case("g") || unit.eq_ignore_ascii_case("gib") {
        1024u128.pow(3)
    } else if unit.eq_ignore_ascii_case("t") || unit.eq_ignore_ascii_case("tib") {
        1024u128.pow(4)
    } else if unit.eq_ignore_ascii_case("p") || unit.eq_ignore_ascii_case("pib") {
        1024u128.pow(5)
    } else {
        return Err("unknown traffic-limit unit");
    };

    let int_val: u128 = int_str.parse().map_err(|_| "traffic-limit overflows u64")?;
    let whole = int_val
        .checked_mul(mul)
        .ok_or("traffic-limit overflows u64")?;
    let frac_bytes = if frac_str.is_empty() {
        0u128
    } else {
        let truncated = &frac_str[..frac_str.len().min(18)];
        let frac_val: u128 = truncated
            .parse()
            .map_err(|_| "invalid traffic-limit decimal number")?;
        let scale = 10u128.pow(truncated.len() as u32);
        (frac_val * mul + scale / 2) / scale
    };
    let total = whole
        .checked_add(frac_bytes)
        .ok_or("traffic-limit overflows u64")?;
    if total == 0 {
        return Err("traffic-limit must be positive");
    }
    u64::try_from(total).map_err(|_| "traffic-limit overflows u64")
}

fn deserialize_limit<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    struct LimitVisitor;

    impl<'de> de::Visitor<'de> for LimitVisitor {
        type Value = u64;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a positive integer byte count or size string (e.g. 500MB, 1.5GiB)")
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<u64, E> {
            if v == 0 {
                return Err(E::custom("traffic-limit must be positive"));
            }
            Ok(v)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<u64, E> {
            if v <= 0 {
                return Err(E::custom("traffic-limit must be positive"));
            }
            Ok(v as u64)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<u64, E> {
            parse_traffic_limit(v).map_err(E::custom)
        }
    }

    d.deserialize_any(LimitVisitor).map(Some)
}

fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

fn valid_short_id(s: &str) -> bool {
    s.is_empty()
        || ((2..=16).contains(&s.len())
            && s.len().is_multiple_of(2)
            && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn decode_sudoku_private_key(raw: &str) -> Result<([u8; 8], String)> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.trim())
        .map_err(|_| anyhow::anyhow!("invalid user sudoku-key"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid user sudoku-key"))?;
    let secret = StaticSecret::from(key);
    let public = X25519Public::from(&secret);
    ensure!(
        public.as_bytes().iter().fold(0u8, |a, &b| a | b) != 0,
        "invalid user sudoku-key"
    );
    let digest = Sha256::digest(key);
    let mut uid = [0u8; 8];
    uid.copy_from_slice(&digest[..8]);
    let mut cred = [0u8; 40];
    cred[..8].copy_from_slice(&uid);
    cred[8..].copy_from_slice(public.as_bytes());
    Ok((uid, URL_SAFE_NO_PAD.encode(cred)))
}

fn decode_sudoku_credential(raw: &str) -> Result<[u8; 8]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.trim())
        .map_err(|_| anyhow::anyhow!("invalid user sudoku-credential"))?;
    let cred: [u8; 40] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid user sudoku-credential"))?;
    ensure!(
        cred[8..].iter().fold(0u8, |a, &b| a | b) != 0,
        "invalid user sudoku-credential"
    );
    let mut uid = [0u8; 8];
    uid.copy_from_slice(&cred[..8]);
    Ok(uid)
}

impl User {
    fn validate(&self) -> Result<()> {
        ensure!(valid_label(&self.name), "invalid user name");
        ensure!(
            self.id.as_deref().is_none_or(valid_label),
            "invalid user id"
        );
        ensure!(
            self.traffic_limit != Some(0),
            "traffic-limit must be positive"
        );
        ensure!(
            self.username.as_deref().is_none_or(valid_label),
            "invalid username"
        );
        ensure!(
            self.password.is_some()
                || self.short_password.is_some()
                || self.uuid.is_some()
                || self.sudoku_key.is_some()
                || self.sudoku_credential.is_some(),
            "user has no credentials"
        );
        for password in [&self.password, &self.short_password].into_iter().flatten() {
            ensure!(!password.trim().is_empty(), "empty user password");
        }
        if let Some(uuid) = &self.uuid {
            ensure!(Uuid::try_parse(uuid).is_ok(), "invalid user uuid");
        }
        if let Some(id) = &self.short_id {
            ensure!(self.uuid.is_some(), "short-id requires a uuid");
            ensure!(valid_short_id(id), "invalid user short-id");
        }
        let derived_sudoku = self
            .sudoku_key
            .as_deref()
            .map(decode_sudoku_private_key)
            .transpose()?;
        let explicit_sudoku_uid = self
            .sudoku_credential
            .as_deref()
            .map(decode_sudoku_credential)
            .transpose()?;
        if let (Some((uid_a, cred_a)), Some(uid_b), Some(raw_cred)) = (
            &derived_sudoku,
            explicit_sudoku_uid,
            self.sudoku_credential.as_deref(),
        ) {
            ensure!(
                *uid_a == uid_b && cred_a == raw_cred.trim(),
                "user sudoku-key and sudoku-credential do not match"
            );
        }
        Ok(())
    }
}

pub struct Directory<'a> {
    by_name: HashMap<&'a str, &'a User>,
    by_id: HashMap<&'a str, &'a User>,
}

impl<'a> Directory<'a> {
    pub fn new(users: &'a [User]) -> Result<Self> {
        let mut by_name = HashMap::new();
        let mut by_id = HashMap::new();
        for (index, user) in users.iter().enumerate() {
            user.validate().with_context(|| format!("users[{index}]"))?;
            ensure!(
                by_name.insert(user.name.as_str(), user).is_none(),
                "duplicate user name at users[{index}]"
            );
            if let Some(id) = user.id.as_deref() {
                ensure!(
                    by_id.insert(id, user).is_none(),
                    "duplicate user id at users[{index}]"
                );
            }
        }
        Ok(Self { by_name, by_id })
    }

    fn resolve(&self, reference: &Value) -> Result<&'a User> {
        let user = match reference {
            Value::String(name) => self.by_name.get(name.as_str()),
            Value::Object(fields) if fields.len() == 1 => {
                if let Some(name) = fields.get("name").and_then(Value::as_str) {
                    self.by_name.get(name)
                } else if let Some(id) = fields.get("id").and_then(parse_id) {
                    self.by_id.get(id.as_str())
                } else {
                    bail!("expected a user name or id");
                }
            }
            _ => bail!("expected a user name or a single name/id selector"),
        };
        user.copied().context("unknown user reference")
    }

    /// Returns the users in the order of the credentials. An empty vector means that there are no
    /// references. Commit edits only after all checks pass.
    pub fn expand(
        &self,
        kind: &str,
        options: &mut Options,
        inbound: bool,
    ) -> Result<Vec<Option<Arc<str>>>> {
        let single = options.get("user");
        let list = options
            .get("users")
            .and_then(Value::as_array)
            .filter(|entries| entries.iter().any(|entry| entry.get("user").is_some()));
        if single.is_none() && list.is_none() {
            return Ok(Vec::new());
        }
        let login = crate::Protocol::find(kind)
            .and_then(|protocol| protocol.login)
            .context("user references unsupported for this protocol")?;
        ensure!(
            ![
                "auth",
                "username",
                "password",
                "short-password",
                "uuid",
                "credential",
            ]
            .iter()
            .any(|key| options.contains_key(*key))
                && (inbound || login != Login::Sudoku || !options.contains_key("private-key")),
            "user references conflict with node credentials"
        );

        let mut updates = Options::new();
        let mut names = Vec::new();
        let mut short_ids = Vec::new();
        let mut has_missing_short_id = false;
        if let Some(reference) = single {
            ensure!(
                !inbound || login == Login::Shadowsocks,
                "single-user reference on inbound is not supported; use users list"
            );
            ensure!(
                !options.contains_key("users"),
                "user and users are mutually exclusive"
            );
            let user = self.resolve(reference)?;
            login.write_auth(user, &mut updates, false)?;
            names.push(Some(Arc::from(user.name.as_str())));
            short_ids.extend(user.short_id.as_deref());
        } else if let Some(entries) = list {
            ensure!(
                inbound && login != Login::Shadowsocks,
                "user lists unsupported here"
            );
            let mut expanded = entries.clone();
            for (index, entry) in expanded.iter_mut().enumerate() {
                let fields = entry
                    .as_object_mut()
                    .context("expected an object in users")?;
                let Some(reference) = fields.remove("user") else {
                    names.push(None);
                    has_missing_short_id = true;
                    continue;
                };
                ensure!(
                    fields
                        .keys()
                        .all(|key| login == Login::Vless && key == "transconf-override"),
                    "unexpected field or credential override at users[{index}]"
                );
                let user = self
                    .resolve(&reference)
                    .with_context(|| format!("users[{index}]"))?;
                login
                    .write_auth(user, fields, true)
                    .with_context(|| format!("users[{index}]"))?;
                names.push(Some(Arc::from(user.name.as_str())));
                if let Some(id) = user.short_id.as_deref() {
                    short_ids.push(id);
                } else {
                    has_missing_short_id = true;
                }
            }
            login.check_identities(&expanded)?;
            updates.insert("users".into(), Value::Array(expanded));
        }
        if login == Login::Vless {
            apply_short_ids(
                options,
                &mut updates,
                inbound,
                short_ids,
                has_missing_short_id,
            )?;
        }
        options.remove("user");
        options.extend(updates);
        Ok(names)
    }
}

/// The kind of credentials that a protocol takes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Login {
    Basic,
    Shadowsocks,
    Hy2,
    Vless,
    Tuic,
    /// Only a password, for AnyTLS and Tsubasa.
    Password,
    Sudoku,
}

impl Login {
    fn write_auth(self, user: &User, fields: &mut Options, in_list: bool) -> Result<()> {
        match self {
            Self::Basic => {
                let username = user.username.as_deref().unwrap_or(&user.name);
                let password = user
                    .short_password
                    .as_ref()
                    .or(user.password.as_ref())
                    .context("user requires a short-password or password")?;
                if in_list {
                    fields.insert("username".into(), json!(username));
                    fields.insert("password".into(), json!(password));
                } else {
                    fields.insert(
                        "auth".into(),
                        json!({"username": username, "password": password}),
                    );
                }
            }
            Self::Shadowsocks | Self::Hy2 => {
                let password = user.password.as_ref().context("user requires a password")?;
                let key = if in_list { "auth" } else { "password" };
                fields.insert(key.into(), json!(password));
            }
            Self::Password => {
                let password = user.password.as_ref().context("user requires a password")?;
                fields.insert("password".into(), json!(password));
            }
            Self::Sudoku => {
                if in_list {
                    let cred = match (&user.sudoku_credential, &user.sudoku_key) {
                        (Some(c), _) => c.trim().to_owned(),
                        (None, Some(k)) => decode_sudoku_private_key(k)?.1,
                        (None, None) => {
                            bail!("user requires a sudoku-credential or sudoku-key")
                        }
                    };
                    fields.insert("credential".into(), json!(cred));
                    fields.insert("name".into(), json!(&user.name));
                } else {
                    let key = user
                        .sudoku_key
                        .as_ref()
                        .context("user requires a sudoku-key")?;
                    fields.insert("private-key".into(), json!(key.trim()));
                }
            }
            Self::Vless => {
                let uuid = user.uuid.as_ref().context("user requires a uuid")?;
                fields.insert("uuid".into(), json!(uuid));
            }
            Self::Tuic => {
                let uuid = user.uuid.as_ref().context("user requires a uuid")?;
                fields.insert("uuid".into(), json!(uuid));
                if let Some(password) = &user.password {
                    fields.insert("password".into(), json!(password));
                }
            }
        }
        Ok(())
    }

    // Repeated references and inline aliases of the same login would make
    // attribution depend on the protocol's lookup order.
    fn check_identities(self, entries: &[Value]) -> Result<()> {
        #[derive(PartialEq, Eq, Hash)]
        enum Identity<'a> {
            Basic(&'a str, &'a str),
            Hy2(&'a str),
            Password(&'a str),
            Sudoku([u8; 8]),
            Vless(Uuid),
            Tuic(Uuid),
        }
        let mut seen = HashSet::new();
        for (index, entry) in entries.iter().enumerate() {
            let required = |key: &str| {
                entry
                    .get(key)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .with_context(|| format!("missing {key} at users[{index}]"))
            };
            let identity = match self {
                Self::Basic => Identity::Basic(required("username")?, required("password")?),
                Self::Hy2 => Identity::Hy2(required("auth")?),
                Self::Password => Identity::Password(required("password")?),
                Self::Sudoku => {
                    let uid = decode_sudoku_credential(required("credential")?)
                        .with_context(|| format!("invalid credential at users[{index}]"))?;
                    Identity::Sudoku(uid)
                }
                Self::Vless => {
                    ensure!(
                        entry.get("short-id").is_none() && entry.get("short-ids").is_none(),
                        "configure short-ids on the VLESS node"
                    );
                    let uuid = Uuid::try_parse(required("uuid")?)
                        .ok()
                        .with_context(|| format!("invalid uuid at users[{index}]"))?;
                    Identity::Vless(uuid)
                }
                Self::Tuic => {
                    let uuid = Uuid::try_parse(required("uuid")?)
                        .ok()
                        .with_context(|| format!("invalid uuid at users[{index}]"))?;
                    Identity::Tuic(uuid)
                }
                Self::Shadowsocks => bail!("user lists unsupported for Shadowsocks"),
            };
            ensure!(seen.insert(identity), "duplicate login at users[{index}]");
        }
        Ok(())
    }
}

fn apply_short_ids(
    options: &Options,
    updates: &mut Options,
    inbound: bool,
    ids: Vec<&str>,
    has_missing_short_id: bool,
) -> Result<()> {
    ensure!(
        !options.contains_key("short-id") && !options.contains_key("short-ids"),
        "configure short-id/short-ids under transport.config"
    );
    let Some(raw_transport) = options.get("transport") else {
        return Ok(());
    };
    let transport_type = raw_transport
        .as_object()
        .and_then(|t| t.get("type"))
        .and_then(Value::as_str);
    if matches!(
        transport_type,
        Some(kind) if kind != "reality"
    ) {
        return Ok(());
    }
    let mut transport = raw_transport
        .as_object()
        .context("expected a transport object")?
        .clone();
    let mut trans_config = match transport.get("config") {
        Some(value) => value
            .as_object()
            .context("expected a transport.config object")?
            .clone(),
        None => Options::new(),
    };

    if !inbound {
        ensure!(
            !trans_config.contains_key("short-ids"),
            "expected short-id under transport.config on VLESS outbound"
        );
        if let Some(id) = ids.first() {
            if let Some(explicit) = trans_config.get("short-id") {
                ensure!(
                    explicit
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(id)),
                    "conflicting outbound short-id"
                );
            } else {
                trans_config.insert("short-id".into(), json!(id));
                transport.insert("config".into(), Value::Object(trans_config));
                updates.insert("transport".into(), Value::Object(transport));
            }
        }
        return Ok(());
    }
    ensure!(
        !(trans_config.contains_key("short-id") && trans_config.contains_key("short-ids")),
        "short-id and short-ids under transport.config are mutually exclusive"
    );
    if ids.is_empty() {
        return Ok(());
    }
    // Never extend an explicit allowlist, even an empty one.
    if let Some(explicit) = trans_config.get("short-id") {
        let allowed = explicit.as_str().context("expected a short-id string")?;
        for id in ids {
            ensure!(
                allowed.eq_ignore_ascii_case(id),
                "user short-id outside node short-ids"
            );
        }
    } else if let Some(explicit) = trans_config.get("short-ids") {
        let allowed = explicit.as_array().context("expected a short-ids array")?;
        for id in ids {
            ensure!(
                allowed
                    .iter()
                    .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(id))),
                "user short-id outside node short-ids"
            );
        }
    } else {
        let mut seen = HashSet::new();
        let mut unique: Vec<_> = ids
            .into_iter()
            .filter(|id| seen.insert(id.to_ascii_lowercase()))
            .collect();
        if has_missing_short_id && seen.insert(String::new()) {
            unique.push("");
        }
        trans_config.insert("short-ids".into(), json!(unique));
        transport.insert("config".into(), Value::Object(trans_config));
        updates.insert("transport".into(), Value::Object(transport));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(n: u128) -> String {
        Uuid::from_u128(n).to_string()
    }

    fn users() -> Vec<User> {
        serde_json::from_value(json!([
            {"name":"a","id":7,"traffic-limit":4096,"username":"login",
             "password":"test-long","short-password":"test-short","uuid":uuid(10),"short-id":"aB"},
            {"name":"b","id":"beta","password":"test-fallback","uuid":uuid(11),"short-id":"01"},
            {"name":"c","short-password":"test-only"},
            {"name":"d","uuid":uuid(12),"short-id":"Ab"},
            {"name":"e","uuid":uuid(13)}
        ]))
        .unwrap()
    }

    fn rejected(dir: &Directory<'_>, kind: &str, inbound: bool, mut node: Value) {
        let before = node.clone();
        let error = dir
            .expand(kind, node.as_object_mut().unwrap(), inbound)
            .unwrap_err();
        assert!(node == before);
        let error = format!("{error:#}");
        assert!(!error.contains("test-") && !error.contains(&uuid(10)));
    }

    #[test]
    fn strict_definitions() {
        let records = users();
        assert_eq!(records[0].id.as_deref(), Some("7"));
        assert_eq!(records[0].traffic_limit, Some(4096));
        assert_eq!(records[1].id.as_deref(), Some("beta"));
        for invalid in [
            json!({"id":-1}),
            json!({"id":1.5}),
            json!({"id":null}),
            json!({"id":true}),
            json!({"traffic-limit":0}),
            json!({"traffic-limit":-1}),
            json!({"traffic-limit":1.5}),
            json!({"traffic-limit":""}),
            json!({"traffic-limit":"1XB"}),
            json!({"unknown":"test-value"}),
            json!({"password":1234567}),
        ] {
            let mut record = json!({"name":"a", "password":"test-value"});
            record
                .as_object_mut()
                .unwrap()
                .extend(invalid.as_object().unwrap().clone());
            let error = serde_json::from_value::<User>(record)
                .err()
                .unwrap()
                .to_string();
            assert!(!error.contains("test-value") && !error.contains("1234567"));
        }
        for invalid in [
            json!({"name":" ","password":"test-value"}),
            json!({"name":"a","id":"","password":"test-value"}),
            json!({"name":"a"}),
            json!({"name":"a","username":"","password":"test-value"}),
            json!({"name":"a","password":" "}),
            json!({"name":"a","short-password":"","password":"test-value"}),
            json!({"name":"a","uuid":"test-value"}),
            json!({"name":"a","short-id":"ab","password":"test-value"}),
        ] {
            let record: User = serde_json::from_value(invalid).unwrap();
            let error = Directory::new(&[record]).err().unwrap();
            assert!(!format!("{error:#}").contains("test-value"));
        }
        for id in ["1", "gg", "000000000000000000"] {
            let record: User =
                serde_json::from_value(json!({"name":"a","uuid":uuid(1),"short-id":id})).unwrap();
            assert!(Directory::new(&[record]).is_err());
        }
        let empty_short_id: User =
            serde_json::from_value(json!({"name":"a","uuid":uuid(1),"short-id":""})).unwrap();
        assert!(Directory::new(&[empty_short_id]).is_ok());
    }

    #[test]
    fn tsubasa_takes_the_password_of_a_user() {
        let records = users();
        let dir = Directory::new(&records).unwrap();
        let mut node =
            json!({"users": [{"user":"a"}, {"name":"x","password":"own"}, {"user":{"id":"beta"}}]});
        let names = dir
            .expand("tsubasa", node.as_object_mut().unwrap(), true)
            .unwrap();
        assert_eq!(
            node["users"],
            json!([
                {"password":"test-long"}, {"name":"x","password":"own"}, {"password":"test-fallback"}
            ])
        );
        let names: Vec<_> = names.iter().map(Option::as_deref).collect();
        assert_eq!(names, [Some("a"), None, Some("b")]);

        let mut node = json!({"user": "a"});
        dir.expand("tsubasa", node.as_object_mut().unwrap(), false)
            .unwrap();
        assert_eq!(node, json!({"password":"test-long"}));

        // The password of the node comes first in the protocol and would shift the users.
        rejected(
            &dir,
            "tsubasa",
            true,
            json!({"password":"test-x","users":[{"user":"a"}]}),
        );
        rejected(&dir, "tsubasa", true, json!({"users":[{"user":"d"}]}));
        rejected(
            &dir,
            "tsubasa",
            true,
            json!({"users":[{"user":"a"},{"user":"a"}]}),
        );
    }

    #[test]
    fn traffic_limit_units() {
        let parse = |val: Value| -> Result<Option<u64>, serde_json::Error> {
            let user: User = serde_json::from_value(json!({
                "name": "u",
                "password": "p",
                "traffic-limit": val,
            }))?;
            Ok(user.traffic_limit)
        };

        let valid: &[(Value, u64)] = &[
            (json!(1), 1),
            (json!(1073741824), 1_073_741_824),
            (json!(u64::MAX), u64::MAX),
            (json!("1"), 1),
            (json!("1073741824"), 1_073_741_824),
            (json!("  42  "), 42),
            (json!("100B"), 100),
            (json!("100 b"), 100),
            (json!("1KB"), 1_000),
            (json!("500 MB"), 500_000_000),
            (json!("2gb"), 2_000_000_000),
            (json!("3TB"), 3_000_000_000_000),
            (json!("1PB"), 1_000_000_000_000_000),
            (json!("1K"), 1024),
            (json!("1KiB"), 1024),
            (json!("10kib"), 10 * 1024),
            (json!("2M"), 2 * 1024 * 1024),
            (json!("2MiB"), 2 * 1024 * 1024),
            (json!("1G"), 1024u64.pow(3)),
            (json!("1GiB"), 1024u64.pow(3)),
            (json!("1.5GiB"), 1_610_612_736),
            (json!(" 1.5  gib "), 1_610_612_736),
            (json!("1.5 GB"), 1_500_000_000),
            (json!("0.5KB"), 500),
            (json!("2T"), 2 * 1024u64.pow(4)),
            (json!("2.5TiB"), 2_748_779_069_440),
            (json!("1P"), 1024u64.pow(5)),
            (json!("1PiB"), 1024u64.pow(5)),
            (json!(u64::MAX.to_string()), u64::MAX),
        ];
        for (input, expected) in valid {
            assert_eq!(
                parse(input.clone()).unwrap_or_else(|e| panic!("failed for {input}: {e}")),
                Some(*expected),
                "input={input}"
            );
        }

        // Omitted field yields None
        let omitted: User = serde_json::from_value(json!({"name": "u", "password": "p"})).unwrap();
        assert_eq!(omitted.traffic_limit, None);

        let invalid = [
            json!(0),
            json!(-1),
            json!(1.5),
            json!(true),
            json!(null),
            json!(""),
            json!("   "),
            json!("0"),
            json!("0B"),
            json!("0GB"),
            json!("0.0GiB"),
            json!("0.1B"),
            json!("-1"),
            json!("-5MB"),
            json!("NaN"),
            json!("inf"),
            json!("Infinity"),
            json!("1e5"),
            json!(".5GB"),
            json!("1.GB"),
            json!("1.2.3GB"),
            json!("10XB"),
            json!("10 Ki B"),
            json!("GB"),
            json!("20000PiB"),
            json!("18446744073709551616"),
        ];
        for input in invalid {
            assert!(
                parse(input.clone()).is_err(),
                "expected error for invalid traffic-limit {input}"
            );
        }
    }

    #[test]
    fn duplicate_names_and_normalized_ids() {
        for second in [json!({"name":"a","id":8}), json!({"name":"b","id":"7"})] {
            let mut second = second;
            second["password"] = json!("test-value");
            let records: Vec<User> = serde_json::from_value(json!([
                {"name":"a","id":7,"password":"test-other"}, second
            ]))
            .unwrap();
            assert!(Directory::new(&records).is_err());
        }
    }

    #[test]
    fn single_user_mappings_and_selectors() -> Result<()> {
        let records = users();
        let dir = Directory::new(&records)?;
        for kind in [
            "http", "https", "socks5", "naive", "ss", "ss2022", "hy2", "anytls", "vless", "lfp",
            "tuic",
        ] {
            for reference in [
                json!("a"),
                json!({"name":"a"}),
                json!({"id":7}),
                json!({"id":"7"}),
            ] {
                let mut node = json!({"user":reference,"port":1000});
                let names = dir.expand(kind, node.as_object_mut().unwrap(), false)?;
                assert_eq!(names, [Some(Arc::from("a"))]);
                let expected = match kind {
                    "http" | "https" | "socks5" | "naive" => {
                        json!({"auth":{"username":"login","password":"test-short"},"port":1000})
                    }
                    "vless" | "lfp" => json!({"uuid":uuid(10),"port":1000}),
                    "tuic" => json!({"uuid":uuid(10),"password":"test-long","port":1000}),
                    _ => json!({"password":"test-long","port":1000}),
                };
                assert!(node == expected);
            }
        }
        let mut tuic_empty_pw = json!({"user":"e","port":1000});
        dir.expand("tuic", tuic_empty_pw.as_object_mut().unwrap(), false)?;
        assert_eq!(tuic_empty_pw, json!({"uuid":uuid(13),"port":1000}));
        for kind in ["ss", "ss2022"] {
            for reference in [
                json!("a"),
                json!({"name":"a"}),
                json!({"id":7}),
                json!({"id":"7"}),
            ] {
                let mut node = json!({"user":reference,"port":1000});
                let names = dir.expand(kind, node.as_object_mut().unwrap(), true)?;
                assert_eq!(names, [Some(Arc::from("a"))]);
                assert!(node == json!({"password":"test-long","port":1000}));
            }
        }
        for kind in [
            "http", "https", "socks5", "mixed", "naive", "hy2", "anytls", "vless", "lfp", "tuic",
        ] {
            rejected(&dir, kind, true, json!({"user":"a","port":1000}));
        }
        Ok(())
    }

    #[test]
    fn mixed_inbound_order_and_password_fallback() -> Result<()> {
        let records = users();
        let dir = Directory::new(&records)?;
        for kind in ["http", "https", "socks5", "mixed", "naive", "hy2", "anytls"] {
            let inline = if kind == "hy2" {
                json!({"auth":"test-inline"})
            } else if kind == "anytls" {
                json!({"password":"test-inline"})
            } else {
                json!({"username":"local","password":"test-inline"})
            };
            let mut node = json!({"users":[{"user":{"id":"beta"}},inline,{"user":"a"}]});
            let names = dir.expand(kind, node.as_object_mut().unwrap(), true)?;
            assert_eq!(names, [Some(Arc::from("b")), None, Some(Arc::from("a"))]);
            let expected = if kind == "hy2" {
                json!([{"auth":"test-fallback"},inline,{"auth":"test-long"}])
            } else if kind == "anytls" {
                json!([{"password":"test-fallback"},inline,{"password":"test-long"}])
            } else {
                json!([{"username":"b","password":"test-fallback"},inline,
                       {"username":"login","password":"test-short"}])
            };
            assert!(node["users"] == expected);
        }
        Ok(())
    }

    #[test]
    fn vless_collects_only_explicit_ids_in_order() -> Result<()> {
        let records = users();
        let dir = Directory::new(&records)?;
        let inline = json!({"uuid":uuid(14),"flow":"custom"});
        let mut node = json!({
            "users":[inline,{"user":"b","transconf-override":{"flow":"xtls-rprx-vision","vision-seed":{"packets":1}}},{"user":"a","transconf-override":{"flow":"custom"}},{"user":"d"},{"user":"e"}],
            "transport":{"type":"reality"}
        });
        let names = dir.expand("vless", node.as_object_mut().unwrap(), true)?;
        assert_eq!(
            names,
            [
                None,
                Some(Arc::from("b")),
                Some(Arc::from("a")),
                Some(Arc::from("d")),
                Some(Arc::from("e"))
            ]
        );
        assert!(
            node == json!({
                "users":[inline,{"uuid":uuid(11),"transconf-override":{"flow":"xtls-rprx-vision","vision-seed":{"packets":1}}},{"uuid":uuid(10),"transconf-override":{"flow":"custom"}},{"uuid":uuid(12)},{"uuid":uuid(13)}],
                "transport":{"type":"reality","config":{"short-ids":["01","aB",""]}}
            })
        );
        let mut all_explicit = json!({
            "users":[{"user":"b"},{"user":"a"},{"user":"d"}],
            "transport":{"type":"reality"}
        });
        dir.expand("vless", all_explicit.as_object_mut().unwrap(), true)?;
        assert_eq!(
            all_explicit["transport"]["config"]["short-ids"],
            json!(["01", "aB"])
        );
        let mut singular_inbound = json!({
            "users":[{"user":"a"}],
            "transport":{"type":"reality","config":{"short-id":"AB"}}
        });
        dir.expand("vless", singular_inbound.as_object_mut().unwrap(), true)?;
        assert_eq!(
            singular_inbound["transport"]["config"]["short-id"],
            json!("AB")
        );
        let mut no_id = json!({"users":[{"user":"e"}]});
        dir.expand("vless", no_id.as_object_mut().unwrap(), true)?;
        assert!(no_id == json!({"users":[{"uuid":uuid(13)}]}));

        let mut out_node = json!({"user":"a","transport":{"type":"reality","config":{"server-name":"cover.example"}}});
        dir.expand("vless", out_node.as_object_mut().unwrap(), false)?;
        assert_eq!(out_node["transport"]["config"]["short-id"], json!("aB"));
        assert_eq!(
            out_node["transport"]["config"]["server-name"],
            json!("cover.example")
        );
        Ok(())
    }

    #[test]
    fn vless_preserves_node_policy() -> Result<()> {
        let records = users();
        let dir = Directory::new(&records)?;
        let mut node = json!({
            "users":[{"user":"a"},{"user":"b"}],
            "transport":{"type":"reality","config":{"short-ids":["01","AB","ff"]}}
        });
        dir.expand("vless", node.as_object_mut().unwrap(), true)?;
        assert!(node["transport"]["config"]["short-ids"] == json!(["01", "AB", "ff"]));
        for ids in [json!([]), json!(["ab"]), json!(null), json!("ab")] {
            rejected(
                &dir,
                "vless",
                true,
                json!({"users":[{"user":"a"},{"user":"b"}],"transport":{"config":{"short-ids":ids}}}),
            );
        }
        rejected(&dir, "vless", false, json!({"user":"a","short-id":"ff"}));
        rejected(
            &dir,
            "vless",
            false,
            json!({"user":"a","transport":{"config":{"short-id":"ff"}}}),
        );
        rejected(&dir, "vless", true, json!({"user":"a","short-id":"ff"}));
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a"}],"short-id":"ff"}),
        );
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a"}],"short-ids":["aB"]}),
        );
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a"}],"transport":{"config":{"short-id":"ff"}}}),
        );
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a","short-id":"ff"}]}),
        );
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a","security":{"type":"reality"}}]}),
        );
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a","security-override":{"vision-seed":{"packets":1}}}]}),
        );
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a","flow":"xtls-rprx-vision"}]}),
        );
        for kind in ["ws", "wss", "tls", "tcp"] {
            let mut outbound = json!({"user": "a", "transport": {"type": kind}});
            dir.expand("vless", outbound.as_object_mut().unwrap(), false)?;
            assert!(outbound["transport"].get("config").is_none());

            let mut inbound = json!({"users": [{"user": "a"}], "transport": {"type": kind}});
            dir.expand("vless", inbound.as_object_mut().unwrap(), true)?;
            assert!(inbound["transport"].get("config").is_none());
        }
        Ok(())
    }

    #[test]
    fn invalid_references_and_conflicts_are_atomic() -> Result<()> {
        let records = users();
        let dir = Directory::new(&records)?;
        for reference in [
            json!("test-unknown"),
            json!({"id":9}),
            json!(7),
            json!(null),
            json!({}),
            json!({"id":-1}),
            json!({"name":"a","id":7}),
            json!({"name":"a","extra":true}),
        ] {
            rejected(&dir, "http", false, json!({"user":reference}));
            rejected(&dir, "http", true, json!({"users":[{"user":reference}]}));
        }
        for node in [
            json!({"user":"a","users":[]}),
            json!({"user":"a","password":"test-inline"}),
            json!({"users":[{"user":"a"},{"user":"test-unknown"}]}),
            json!({"users":[{"user":"a"},{"user":{"id":7}}]}),
            json!({"users":[{"user":"a"},{"auth":"test-long"}]}),
            json!({"users":[{"user":"a","auth":"test-inline"}]}),
            json!({"users":[{"user":"a"},{}]}),
            json!({"users":[{"user":"a"},null]}),
            json!({"users":[{"user":"a"}],"password":"test-inline"}),
        ] {
            rejected(&dir, "hy2", true, node);
        }
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a"},{"uuid":uuid(10).to_uppercase()}]}),
        );
        rejected(&dir, "vless", false, json!({"user":"a","uuid":uuid(11)}));
        rejected(&dir, "http", false, json!({"user":"a","auth":{}}));
        rejected(
            &dir,
            "http",
            true,
            json!({"users":[{"user":"a"}],"auth":{}}),
        );
        rejected(&dir, "http", false, json!({"user":"d"}));
        rejected(&dir, "http", true, json!({"users":[{"user":"d"}]}));
        rejected(&dir, "vless", false, json!({"user":"c"}));
        rejected(&dir, "other", false, json!({"user":"a"}));
        rejected(&dir, "http", false, json!({"users":[{"user":"a"}]}));
        for kind in ["ss", "ss2022", "hy2"] {
            rejected(&dir, kind, false, json!({"user":"c"}));
        }
        for kind in ["ss", "ss2022"] {
            rejected(&dir, kind, true, json!({"users":[{"user":"a"}]}));
        }
        Ok(())
    }

    #[test]
    fn inline_only_is_untouched() -> Result<()> {
        let dir = Directory::new(&[])?;
        for (kind, mut node) in [
            ("hy2", json!({"users":[{"auth":"test-inline"}]})),
            (
                "http",
                json!({"users":[{"username":"local","password":"test-inline"}]}),
            ),
            ("other", json!({"custom":true})),
        ] {
            let before = node.clone();
            assert!(
                dir.expand(kind, node.as_object_mut().unwrap(), true)?
                    .is_empty()
            );
            assert!(node == before);
        }
        Ok(())
    }

    #[test]
    fn reality_vision_expands_user_short_ids() -> Result<()> {
        let records = users();
        let dir = Directory::new(&records)?;

        let mut out = json!({
            "user": "a",
            "transport": {
                "type": "reality",
                "config": { "public-key": "k", "server-name": "cover.example" }
            }
        });
        dir.expand("vless", out.as_object_mut().unwrap(), false)?;
        assert_eq!(out["uuid"], json!(uuid(10)));
        assert_eq!(out["transport"]["config"]["short-id"], json!("aB"));

        let mut inb = json!({
            "users": [{"user": "a"}, {"user": "b"}, {"user": "e"}],
            "transport": {
                "type": "reality",
                "config": { "private-key": "k", "server-name": "cover.example", "target": "127.0.0.1:443" }
            }
        });
        dir.expand("vless", inb.as_object_mut().unwrap(), true)?;
        assert_eq!(
            inb["transport"]["config"]["short-ids"],
            json!(["aB", "01", ""])
        );
        Ok(())
    }
}
