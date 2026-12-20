use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::IpAddr};

#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum Addresses {
    One(IpAddr),
    Many(Vec<IpAddr>),
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Hosts {
    pub enable: bool,
    #[serde(rename(deserialize = "enable-system"))]
    pub use_system: bool,
    #[serde(rename(deserialize = "enable-config"))]
    pub use_config: bool,
    #[serde(skip_serializing)]
    pub entries: HashMap<String, Addresses>,
}

impl Default for Hosts {
    fn default() -> Self {
        Self {
            enable: false,
            use_system: false,
            use_config: true,
            entries: HashMap::new(),
        }
    }
}

fn canonical(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Default)]
pub(super) struct HostTable(HashMap<String, Vec<IpAddr>>);

impl HostTable {
    pub(super) fn new(config: &Hosts, system: &str) -> Result<Self> {
        let mut table = Self::default();
        if !config.enable {
            return Ok(table);
        }
        if config.use_system {
            for line in system.lines() {
                let mut parts = line
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace();
                let Some(ip) = parts.next().and_then(|s| s.parse::<IpAddr>().ok()) else {
                    continue;
                };
                for alias in parts {
                    let values = table.0.entry(canonical(alias)).or_default();
                    if !values.contains(&ip) {
                        values.push(ip);
                    }
                }
            }
        }
        if config.use_config {
            let mut entries = HashMap::new();
            for (name, addresses) in &config.entries {
                let key = canonical(name);
                ensure!(
                    !key.is_empty()
                        && !key.contains(char::is_whitespace)
                        && key.parse::<IpAddr>().is_err(),
                    "invalid hosts name"
                );
                let ips = match addresses {
                    Addresses::One(ip) => vec![*ip],
                    Addresses::Many(ips) => ips.clone(),
                };
                ensure!(!ips.is_empty(), "empty hosts address list");
                ensure!(entries.insert(key, ips).is_none(), "duplicate hosts name");
            }
            // Explicit names override all system addresses for that name.
            table.0.extend(entries);
        }
        Ok(table)
    }

    pub(super) fn validate(&self, fake_ip: &super::FakeIp) -> Result<()> {
        ensure!(
            self.0.values().flatten().all(|ip| !fake_ip.contains(*ip)),
            "hosts address conflicts with active fake-ip range"
        );
        Ok(())
    }

    pub(super) fn lookup(&self, name: &str) -> Option<&[IpAddr]> {
        if self.0.is_empty() {
            return None;
        }
        self.0.get(&canonical(name)).map(Vec::as_slice)
    }
}
