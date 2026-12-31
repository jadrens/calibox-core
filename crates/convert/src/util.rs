use anyhow::{Result, bail};
use serde_json::{Map, Value};

pub fn ensure_object<'a>(
    parent: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Map<String, Value>> {
    match parent.get(key) {
        Some(Value::Object(_)) => {}
        Some(Value::Null) | None => {
            parent.insert(key.to_owned(), Value::Object(Map::new()));
        }
        Some(_) => bail!("{key} must be a mapping"),
    }
    Ok(parent
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .expect("object inserted above"))
}

pub fn insert_missing(map: &mut Map<String, Value>, key: &str, val: Value) {
    if map.get(key).is_none_or(Value::is_null) {
        map.insert(key.to_owned(), val);
    }
}

pub fn is_empty_array(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Array(items)) => items.is_empty(),
        _ => false,
    }
}

pub fn yaml_bool(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "y" | "on" => Some(true),
            "false" | "no" | "n" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub fn yaml_u16(value: Option<&Value>) -> Option<u16> {
    match value? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

pub fn scalar_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A field that the source format accepts either as a scalar or as a list.
pub(crate) fn list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items.iter().filter_map(scalar_as_string).collect(),
        Some(other) => scalar_as_string(other).into_iter().collect(),
        None => Vec::new(),
    }
}

/// A nonempty trimmed string field.
pub(crate) fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(crate) fn object<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Map<String, Value>> {
    map.get(key).and_then(Value::as_object)
}

pub(crate) fn array<'a>(map: &'a Map<String, Value>, key: &str) -> &'a [Value] {
    map.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Whether a field is set to something other than null, false, zero or an empty value.
pub(crate) fn is_set(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Entries that are set, by key. The order must not depend on serde_json's `preserve_order`
/// feature, which any crate in the build can turn on.
pub(crate) fn sorted(map: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut items: Vec<_> = map.iter().filter(|(_, v)| is_set(v)).collect();
    items.sort_by_key(|(key, _)| *key);
    items
}

/// `name`, or `name 2`, `name 3` and so on if it is taken.
pub fn unique_name(name: &str, taken: impl Fn(&str) -> bool) -> String {
    let numbered = (2..).map(|n| format!("{name} {n}"));
    std::iter::once(name.to_owned())
        .chain(numbered)
        .find(|name| !taken(name))
        .unwrap()
}
