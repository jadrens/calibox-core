//! Assembles a Clash profile from tagged outbounds, resolving tags to unique names.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

use crate::Warnings;

/// Holds the tag of the upstream hop until all outbounds are known.
const DETOUR: &str = "dialer-proxy";

struct Group {
    tag: String,
    name: String,
    kind: String,
    members: Vec<String>,
    options: Map<String, Value>,
}

pub struct Builder<'a> {
    pub warnings: &'a Warnings,
    /// Top-level Clash options other than proxies, groups and rules.
    pub clash: Map<String, Value>,
    pub rules: Vec<String>,
    used: HashSet<String>,
    /// Source tag to Clash proxy or group name.
    names: HashMap<String, String>,
    /// Source inbound tag to listener name.
    inbounds: HashMap<String, String>,
    listeners: Vec<Value>,
    proxies: Vec<(String, Map<String, Value>)>,
    groups: Vec<Group>,
}

impl<'a> Builder<'a> {
    pub fn new(warnings: &'a Warnings) -> Self {
        let reserved = [
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "GLOBAL",
            "PASS",
            "COMPATIBLE",
        ];
        Self {
            warnings,
            clash: Map::new(),
            rules: Vec::new(),
            used: reserved.map(str::to_owned).into(),
            names: HashMap::new(),
            inbounds: HashMap::new(),
            listeners: Vec::new(),
            proxies: Vec::new(),
            groups: Vec::new(),
        }
    }

    pub fn warn(&self, message: impl Into<String>) {
        self.warnings.push(message.into());
    }

    /// A name that is unused and safe in a comma-separated rule.
    fn unique(&mut self, wanted: &str) -> String {
        let clean = wanted.replace([',', '\n', '\r'], " ");
        let clean = match clean.trim() {
            "" => "node",
            other => other,
        };
        let mut name = clean.to_owned();
        let mut n = 2;
        while !self.used.insert(name.clone()) {
            name = format!("{clean} {n}");
            n += 1;
        }
        name
    }

    /// Makes `tag` an alias of a built-in outbound.
    pub fn alias(&mut self, tag: &str, builtin: &str) {
        self.names
            .entry(tag.to_owned())
            .or_insert_with(|| builtin.to_owned());
    }

    /// Adds a Clash proxy. Its `dialer-proxy`, if any, is a source tag.
    pub fn proxy(&mut self, tag: &str, display: &str, mut proxy: Map<String, Value>) {
        if self.names.contains_key(tag) {
            self.warn(format!("outbound {display:?} skipped: duplicate tag"));
            return;
        }
        // Port hopping does not work through an upstream hop; keep the chain, not the hopping.
        if proxy.contains_key(DETOUR) && proxy.remove("ports").is_some() {
            proxy.remove("hop-interval");
            self.warn(format!(
                "proxy {display:?}: port hopping is off behind an upstream hop"
            ));
        }
        let name = self.unique(display);
        proxy.insert("name".to_owned(), json!(name));
        self.names.insert(tag.to_owned(), name);
        self.proxies.push((tag.to_owned(), proxy));
    }

    /// Adds a select group whose members are source tags.
    pub fn group(&mut self, tag: &str, display: &str, members: Vec<String>) {
        self.group_with(tag, display, "select", members, Map::new());
    }

    /// Adds a group of the given type (`select`, `url-test`, `fallback`, `load-balance`).
    pub fn group_with(
        &mut self,
        tag: &str,
        display: &str,
        kind: &str,
        members: Vec<String>,
        options: Map<String, Value>,
    ) {
        if self.names.contains_key(tag) {
            self.warn(format!("group {display:?} skipped: duplicate tag"));
            return;
        }
        let name = self.unique(display);
        self.names.insert(tag.to_owned(), name.clone());
        self.groups.push(Group {
            tag: tag.to_owned(),
            name,
            kind: kind.to_owned(),
            members,
            options,
        });
    }

    pub fn listener(&mut self, tag: &str, mut listener: Map<String, Value>) {
        let mut name = if tag.is_empty() { "in" } else { tag }.replace([',', '/', '(', ')'], "-");
        while self.inbounds.values().any(|n| *n == name) {
            name.push('_');
        }
        listener.insert("name".to_owned(), json!(name));
        self.inbounds.entry(tag.to_owned()).or_insert(name);
        self.listeners.push(Value::Object(listener));
    }

    pub fn inbound_name(&self, tag: &str) -> Option<&str> {
        self.inbounds.get(tag).map(String::as_str)
    }

    pub fn name(&self, tag: &str) -> Option<&str> {
        self.names.get(tag).map(String::as_str)
    }

    pub fn proxy_tags(&self) -> Vec<String> {
        self.proxies.iter().map(|(tag, _)| tag.clone()).collect()
    }

    /// Settles references between outbounds. Call it once all of them are added and before
    /// `name` is used for rules.
    ///
    /// A node whose upstream hop is unavailable is removed: dialing it directly would bypass the
    /// chain its owner configured.
    pub fn link(&mut self) {
        loop {
            let names = &self.names;
            let mut gone = Vec::new();
            for (tag, proxy) in &self.proxies {
                let Some(detour) = proxy.get(DETOUR).and_then(Value::as_str) else {
                    continue;
                };
                if detour == tag || names.get(detour).is_none_or(|n| n == "REJECT") {
                    self.warnings.push(format!(
                        "proxy {:?} skipped: its upstream outbound is not available",
                        names[tag]
                    ));
                    gone.push(tag.clone());
                }
            }
            for group in &mut self.groups {
                group
                    .members
                    .retain(|m| *m != group.tag && names.contains_key(m));
                if group.members.is_empty() {
                    self.warnings.push(format!(
                        "group {:?} skipped: none of its outbounds is available",
                        group.name
                    ));
                    gone.push(group.tag.clone());
                }
            }
            if gone.is_empty() {
                break;
            }
            for tag in &gone {
                self.names.remove(tag);
            }
            self.proxies.retain(|(tag, _)| !gone.contains(tag));
            self.groups.retain(|group| !gone.contains(&group.tag));
        }
    }

    /// The nodes reachable through a group, without nested groups.
    fn leaves(&self, tag: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
        if !seen.insert(tag.to_owned()) {
            return;
        }
        if let Some(group) = self.groups.iter().find(|g| g.tag == tag) {
            for member in &group.members {
                self.leaves(member, seen, out);
            }
        } else if let Some(name) = self.names.get(tag)
            && name != "REJECT"
            && !out.contains(name)
        {
            out.push(name.clone());
        }
    }

    pub fn finish(mut self) -> Map<String, Value> {
        // The core chains nodes through `dialer` groups, not through select groups.
        let mut dialers: HashMap<String, String> = HashMap::new();
        let mut dialer_groups = Vec::new();
        for index in 0..self.proxies.len() {
            let Some(detour) = self.proxies[index].1.get(DETOUR).and_then(Value::as_str) else {
                continue;
            };
            let detour = detour.to_owned();
            let target = if !self.groups.iter().any(|g| g.tag == detour) {
                self.names[&detour].clone()
            } else if let Some(name) = dialers.get(&detour) {
                name.clone()
            } else {
                let mut members = Vec::new();
                self.leaves(&detour, &mut HashSet::new(), &mut members);
                let name = self.unique(&format!("{} (dialer)", self.names[&detour].clone()));
                self.warn(format!(
                    "group {:?} is used as an upstream hop; its copy {name:?} is switched separately",
                    self.names[&detour]
                ));
                dialer_groups.push(json!({
                    "name": name, "type": "dialer", "hidden": false, "proxies": members,
                }));
                dialers.insert(detour, name.clone());
                name
            };
            self.proxies[index]
                .1
                .insert(DETOUR.to_owned(), json!(target));
        }

        let mut groups: Vec<Value> = self
            .groups
            .iter()
            .map(|group| {
                let mut members: Vec<&str> = Vec::new();
                for name in group.members.iter().map(|m| self.names[m].as_str()) {
                    if !members.contains(&name) {
                        members.push(name);
                    }
                }
                let mut obj = Map::new();
                obj.insert("name".to_owned(), json!(group.name));
                obj.insert("type".to_owned(), json!(group.kind));
                obj.insert("proxies".to_owned(), json!(members));
                obj.extend(group.options.clone());
                Value::Object(obj)
            })
            .collect();
        groups.extend(dialer_groups);

        let mut clash = self.clash;
        let proxies = self.proxies.into_iter().map(|(_, p)| Value::Object(p));
        clash.insert("proxies".to_owned(), proxies.collect());
        clash.insert("proxy-groups".to_owned(), Value::Array(groups));
        clash.insert("rules".to_owned(), json!(self.rules));
        if !self.listeners.is_empty() {
            clash.insert("listeners".to_owned(), Value::Array(self.listeners));
        }
        clash
    }
}
