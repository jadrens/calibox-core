use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value, json};
use uuid::Uuid;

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

fn deserialize_limit<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let limit = std::num::NonZeroU64::deserialize(d)
        .map_err(|_| de::Error::custom("traffic-limit must be a positive byte count"))?;
    Ok(Some(limit.get()))
}

fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

fn valid_short_id(s: &str) -> bool {
    (2..=16).contains(&s.len())
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| b.is_ascii_hexdigit())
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
            self.password.is_some() || self.short_password.is_some() || self.uuid.is_some(),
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

    /// Returns inbound identities in authentication order. An empty vector
    /// means no tracking is needed. Commit edits only after all checks pass.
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
        let protocol = match kind {
            "http" | "https" | "socks5" | "mixed" => Protocol::Basic,
            "ss" | "ss2022" => Protocol::Shadowsocks,
            "hy2" => Protocol::Hy2,
            "vless" => Protocol::Vless,
            _ => bail!("user references unsupported for this protocol"),
        };
        ensure!(
            !["auth", "username", "password", "short-password", "uuid"]
                .iter()
                .any(|key| options.contains_key(*key)),
            "user references conflict with node credentials"
        );

        let mut updates = Options::new();
        let mut names = Vec::new();
        let mut short_ids = Vec::new();
        if let Some(reference) = single {
            ensure!(
                !options.contains_key("users"),
                "user and users are mutually exclusive"
            );
            let user = self.resolve(reference)?;
            protocol.write_auth(user, &mut updates, false)?;
            if inbound {
                names.push(Some(Arc::from(user.name.as_str())));
            }
            short_ids.extend(user.short_id.as_deref());
        } else if let Some(entries) = list {
            ensure!(
                inbound && protocol != Protocol::Shadowsocks,
                "user lists unsupported here"
            );
            let mut expanded = entries.clone();
            for (index, entry) in expanded.iter_mut().enumerate() {
                let fields = entry
                    .as_object_mut()
                    .context("expected an object in users")?;
                let Some(reference) = fields.remove("user") else {
                    names.push(None);
                    continue;
                };
                ensure!(
                    fields.keys().all(|key| protocol == Protocol::Vless
                        && matches!(key.as_str(), "flow" | "security")),
                    "unexpected field or credential override at users[{index}]"
                );
                let user = self
                    .resolve(&reference)
                    .with_context(|| format!("users[{index}]"))?;
                protocol
                    .write_auth(user, fields, true)
                    .with_context(|| format!("users[{index}]"))?;
                names.push(Some(Arc::from(user.name.as_str())));
                short_ids.extend(user.short_id.as_deref());
            }
            protocol.check_identities(&expanded)?;
            updates.insert("users".into(), Value::Array(expanded));
        }
        if protocol == Protocol::Vless {
            apply_short_ids(options, &mut updates, inbound, short_ids)?;
        }
        options.remove("user");
        options.extend(updates);
        Ok(names)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Basic,
    Shadowsocks,
    Hy2,
    Vless,
}

impl Protocol {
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
            Self::Vless => {
                let uuid = user.uuid.as_ref().context("user requires a uuid")?;
                fields.insert("uuid".into(), json!(uuid));
            }
        }
        Ok(())
    }

    // Repeated references and inline aliases of the same login would make
    // attribution depend on the protocol's lookup order.
    fn check_identities(self, entries: &[Value]) -> Result<()> {
        #[derive(PartialEq, Eq, Hash)]
        enum Login<'a> {
            Basic(&'a str, &'a str),
            Hy2(&'a str),
            Vless(Uuid),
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
            let login = match self {
                Self::Basic => Login::Basic(required("username")?, required("password")?),
                Self::Hy2 => Login::Hy2(required("auth")?),
                Self::Vless => {
                    ensure!(
                        entry.get("short-id").is_none() && entry.get("short-ids").is_none(),
                        "configure short-ids on the VLESS node"
                    );
                    let uuid = Uuid::try_parse(required("uuid")?)
                        .ok()
                        .with_context(|| format!("invalid uuid at users[{index}]"))?;
                    Login::Vless(uuid)
                }
                Self::Shadowsocks => bail!("user lists unsupported for Shadowsocks"),
            };
            ensure!(seen.insert(login), "duplicate login at users[{index}]");
        }
        Ok(())
    }
}

fn apply_short_ids(
    options: &Options,
    updates: &mut Options,
    inbound: bool,
    ids: Vec<&str>,
) -> Result<()> {
    if !inbound {
        ensure!(
            !options.contains_key("short-ids"),
            "expected short-id on VLESS outbound"
        );
        if let Some(id) = ids.first() {
            if let Some(explicit) = options.get("short-id") {
                ensure!(
                    explicit
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(id)),
                    "conflicting outbound short-id"
                );
            } else {
                updates.insert("short-id".into(), json!(id));
            }
        }
        return Ok(());
    }
    ensure!(
        !options.contains_key("short-id"),
        "expected short-ids on VLESS inbound"
    );
    if ids.is_empty() {
        return Ok(());
    }
    // Never extend an explicit allowlist, even an empty one.
    if let Some(explicit) = options.get("short-ids") {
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
        let unique: Vec<_> = ids
            .into_iter()
            .filter(|id| seen.insert(id.to_ascii_lowercase()))
            .collect();
        updates.insert("short-ids".into(), json!(unique));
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
            json!({"traffic-limit":"1"}),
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
        for id in ["", "1", "gg", "000000000000000000"] {
            let record: User =
                serde_json::from_value(json!({"name":"a","uuid":uuid(1),"short-id":id})).unwrap();
            assert!(Directory::new(&[record]).is_err());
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
        for inbound in [true, false] {
            for kind in ["http", "https", "socks5", "ss", "ss2022", "hy2", "vless"] {
                for reference in [
                    json!("a"),
                    json!({"name":"a"}),
                    json!({"id":7}),
                    json!({"id":"7"}),
                ] {
                    let mut node = json!({"user":reference,"port":1000});
                    let names = dir.expand(kind, node.as_object_mut().unwrap(), inbound)?;
                    if inbound {
                        assert_eq!(names, [Some(Arc::from("a"))]);
                    } else {
                        assert!(names.is_empty());
                    }
                    let expected = match kind {
                        "http" | "https" | "socks5" => {
                            json!({"auth":{"username":"login","password":"test-short"},"port":1000})
                        }
                        "vless" if inbound => {
                            json!({"uuid":uuid(10),"short-ids":["aB"],"port":1000})
                        }
                        "vless" => json!({"uuid":uuid(10),"short-id":"aB","port":1000}),
                        _ => json!({"password":"test-long","port":1000}),
                    };
                    assert!(node == expected);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn mixed_inbound_order_and_password_fallback() -> Result<()> {
        let records = users();
        let dir = Directory::new(&records)?;
        for kind in ["http", "https", "socks5", "hy2"] {
            let inline = if kind == "hy2" {
                json!({"auth":"test-inline"})
            } else {
                json!({"username":"local","password":"test-inline"})
            };
            let mut node = json!({"users":[{"user":{"id":"beta"}},inline,{"user":"a"}]});
            let names = dir.expand(kind, node.as_object_mut().unwrap(), true)?;
            assert_eq!(names, [Some(Arc::from("b")), None, Some(Arc::from("a"))]);
            let expected = if kind == "hy2" {
                json!([{"auth":"test-fallback"},inline,{"auth":"test-long"}])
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
        let mut node = json!({"users":[inline,{"user":"b","security":"none"},{"user":"a","flow":"custom"},
            {"user":"d"},{"user":"e"}],"transport":{"key":1}});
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
            node == json!({"users":[inline,{"uuid":uuid(11),"security":"none"},{"uuid":uuid(10),"flow":"custom"},
            {"uuid":uuid(12)},{"uuid":uuid(13)}],"short-ids":["01","aB"],"transport":{"key":1}})
        );
        let mut no_id = json!({"user":"e"});
        dir.expand("vless", no_id.as_object_mut().unwrap(), true)?;
        assert!(no_id == json!({"uuid":uuid(13)}));
        Ok(())
    }

    #[test]
    fn vless_preserves_node_policy() -> Result<()> {
        let records = users();
        let dir = Directory::new(&records)?;
        let mut node = json!({"users":[{"user":"a"},{"user":"b"}],"short-ids":["01","AB","ff"]});
        dir.expand("vless", node.as_object_mut().unwrap(), true)?;
        assert!(node["short-ids"] == json!(["01", "AB", "ff"]));
        for ids in [json!([]), json!(["ab"]), json!(null), json!("ab")] {
            rejected(
                &dir,
                "vless",
                true,
                json!({"users":[{"user":"a"},{"user":"b"}],"short-ids":ids}),
            );
        }
        rejected(&dir, "vless", false, json!({"user":"a","short-id":"ff"}));
        rejected(&dir, "vless", true, json!({"user":"a","short-id":"ff"}));
        rejected(
            &dir,
            "vless",
            true,
            json!({"users":[{"user":"a","short-id":"ff"}]}),
        );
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
            rejected(&dir, "http", true, json!({"user":reference}));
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
        rejected(&dir, "http", true, json!({"user":"a","auth":{}}));
        rejected(&dir, "http", true, json!({"user":"d"}));
        rejected(&dir, "vless", false, json!({"user":"c"}));
        rejected(&dir, "other", true, json!({"user":"a"}));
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
                json!({"auth":{"username":"local","password":"test-inline"}}),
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
}
