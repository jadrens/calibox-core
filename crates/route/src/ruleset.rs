use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;

use crate::parser::Parser;
use crate::{DomainSet, Flow, IpSet, Predicate};

pub(super) struct RuleSet {
    domains: DomainSet,
    addresses: IpSet,
    classical: Vec<Predicate>,
}

impl RuleSet {
    pub(super) fn load(dir: &Path, name: &str, parser: &mut Parser<'_>) -> Result<Self> {
        let path = locate(dir, name)?;
        let text = fs::read_to_string(&path).context("cannot read RULE-SET")?;
        let entries =
            entries(&text, &path).map_err(|_| anyhow::anyhow!("invalid RULE-SET YAML"))?;
        let mut domains = DomainSet::default();
        let mut nets = Vec::new();
        let mut classical = Vec::new();
        for (index, line) in entries.iter().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let location = || format!("RULE-SET entry {}", index + 1);
            if line.contains(',') {
                match parser.set_entry(line).with_context(location)? {
                    Predicate::Cidr { net, source: false } => nets.push(net),
                    Predicate::Domain(name) => {
                        domains.full.insert(name);
                    }
                    Predicate::Suffix(suffix) => {
                        domains.suffix.insert(suffix);
                    }
                    rule => classical.push(rule),
                }
            } else if line.contains('/') {
                nets.push(line.parse::<IpNet>().with_context(location)?);
            } else {
                add_domain(&mut domains, line).with_context(location)?;
            }
        }
        Ok(Self {
            domains,
            addresses: IpSet::new(nets),
            classical,
        })
    }

    pub(super) fn matches(&self, flow: &Flow<'_>) -> bool {
        flow.domain.is_some_and(|d| self.domains.contains(d))
            || flow.ip.is_some_and(|ip| self.addresses.contains(ip))
            || self.classical.iter().any(|rule| rule.matches(flow))
    }
}

fn locate(dir: &Path, name: &str) -> Result<PathBuf> {
    let root = dir
        .canonicalize()
        .with_context(|| dir.display().to_string())?;
    for extension in ["", ".yaml", ".yml", ".list", ".txt"] {
        let path = root.join(format!("{name}{extension}"));
        if path.is_file() {
            let path = path.canonicalize()?;
            ensure!(path.starts_with(&root), "RULE-SET outside data directory");
            return Ok(path);
        }
    }
    bail!("cannot find RULE-SET in data directory")
}

fn entries(text: &str, path: &Path) -> Result<Vec<String>> {
    let text = text.trim_start_matches('\u{feff}');
    let first = text
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty() && !s.starts_with('#'))
        .unwrap_or("");
    if matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("yaml" | "yml")
    ) || first.starts_with("payload:")
        || first.starts_with("- ")
        || first == "---"
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum File {
            Provider { payload: Vec<String> },
            Sequence(Vec<String>),
        }
        let (File::Provider { payload } | File::Sequence(payload)) = serde_yaml_ng::from_str(text)?;
        Ok(payload)
    } else {
        Ok(text.lines().map(str::to_owned).collect())
    }
}

fn add_domain(set: &mut DomainSet, line: &str) -> Result<()> {
    let name = line.trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        !name.is_empty() && !name.contains(char::is_whitespace),
        "invalid domain"
    );
    if let Some(suffix) = name.strip_prefix("+.") {
        ensure!(!suffix.is_empty(), "empty suffix");
        set.suffix.insert(suffix.to_owned());
    } else if name.starts_with('.') {
        set.regexes
            .push(Regex::new(&format!(r".+{}$", regex::escape(&name)))?);
    } else if name.contains('*') {
        let labels = name
            .split('.')
            .map(|label| {
                if label == "*" {
                    Ok("[^.]+".to_string())
                } else {
                    ensure!(!label.contains('*'), "wildcard must be a whole label");
                    Ok(regex::escape(label))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        set.regexes
            .push(Regex::new(&format!("^{}$", labels.join(r"\.")))?);
    } else {
        set.full.insert(name);
    }
    Ok(())
}
