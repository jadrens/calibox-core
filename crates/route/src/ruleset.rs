use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::Deserialize;

use crate::parser::Parser;
use crate::predicate::Need;
use crate::{DomainSet, DomainSetBuilder, Flow, IpSet, MatchOutcome, Predicate};

pub(super) struct RuleSet {
    domains: DomainSet,
    addresses: IpSet,
    no_resolve_addresses: IpSet,
    classical: Vec<Predicate>,
}

impl RuleSet {
    pub(super) fn load(dir: &Path, name: &str, parser: &mut Parser<'_>) -> Result<Self> {
        let path = locate(dir, name)?;
        let text = fs::read_to_string(&path).context("cannot read RULE-SET")?;
        let entries =
            entries(&text, &path).map_err(|_| anyhow::anyhow!("invalid RULE-SET YAML"))?;
        let mut domains = DomainSetBuilder::default();
        let mut nets = Vec::new();
        let mut no_resolve_nets = Vec::new();
        let mut classical = Vec::new();
        for (index, line) in entries.iter().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let location = || format!("RULE-SET entry {}", index + 1);
            if line.contains(',') {
                let Some(entry) = parser.set_entry(line).with_context(location)? else {
                    continue;
                };
                match entry {
                    Predicate::Cidr {
                        net,
                        source: false,
                        no_resolve: false,
                    } => nets.push(net),
                    Predicate::Cidr {
                        net,
                        source: false,
                        no_resolve: true,
                    } => no_resolve_nets.push(net),
                    Predicate::Domain(name) => {
                        domains.full.insert(name);
                    }
                    Predicate::Suffix(suffix) => {
                        domains.suffix.insert(suffix);
                    }
                    Predicate::Keyword(keyword) => {
                        domains.keywords.push(keyword);
                    }
                    rule => classical.push(rule),
                }
            } else if line.contains('/') {
                nets.push(crate::canonicalize_ipnet(
                    line.parse::<IpNet>().with_context(location)?,
                ));
            } else {
                add_domain(&mut domains, line).with_context(location)?;
            }
        }
        let perf = parser.perf;
        Ok(Self {
            domains: domains.build(perf.domain_matcher)?,
            addresses: IpSet::new_with_perf(nets, &perf),
            no_resolve_addresses: IpSet::new_with_perf(no_resolve_nets, &perf),
            classical,
        })
    }

    pub(super) fn has_addresses(&self) -> bool {
        !self.addresses.is_empty() || !self.no_resolve_addresses.is_empty()
    }

    pub(super) fn classical(&self) -> &[Predicate] {
        &self.classical
    }

    /// See [`Predicate::known`].
    pub(super) fn known(&self, flow: &Flow<'_>) -> Option<bool> {
        let domains = flow
            .domain
            .is_some_and(|d| self.domains.matches(d, flow.labels));
        let addresses = if self.has_addresses() {
            None
        } else {
            Some(false)
        };
        let own = [Some(domains), addresses].into_iter();
        crate::predicate::decide(
            own.chain(self.classical.iter().map(|r| r.known(flow))),
            true,
        )
    }

    pub(super) fn eval(&self, flow: &Flow<'_>, allow_resolve: bool) -> MatchOutcome {
        let mut missing = Need::default();
        if flow.domain_pending {
            missing.detection = !self.domains.is_empty();
        } else if flow
            .domain
            .is_some_and(|d| self.domains.matches(d, flow.labels))
        {
            return MatchOutcome::Matched;
        }
        if let Some(ip) = flow.ip {
            let ip = ip.to_canonical();
            if self.addresses.contains(ip) || self.no_resolve_addresses.contains(ip) {
                return MatchOutcome::Matched;
            }
        } else if allow_resolve && flow.can_resolve() && !self.addresses.is_empty() {
            missing.add(flow.address_need());
        }
        for rule in &self.classical {
            match rule.eval(flow, allow_resolve) {
                MatchOutcome::Matched => return MatchOutcome::Matched,
                MatchOutcome::NotMatched => {}
                MatchOutcome::Need(need) => missing.add(need),
            }
        }
        if missing.any() {
            MatchOutcome::Need(missing)
        } else {
            MatchOutcome::NotMatched
        }
    }
}

/// The lines of a file with complete rules.
pub(super) fn sub_rules(dir: &Path, name: &str) -> Result<(PathBuf, Vec<String>)> {
    let path = locate(dir, name)?;
    let text = fs::read_to_string(&path).context("cannot read the file")?;
    let lines = entries(&text, &path).map_err(|_| anyhow::anyhow!("invalid YAML"))?;
    Ok((path, lines))
}

fn locate(dir: &Path, name: &str) -> Result<PathBuf> {
    let root = dir
        .canonicalize()
        .with_context(|| dir.display().to_string())?;
    for extension in ["", ".yaml", ".yml", ".list", ".txt"] {
        let path = root.join(format!("{name}{extension}"));
        if path.is_file() {
            let path = path.canonicalize()?;
            ensure!(path.starts_with(&root), "file outside data directory");
            return Ok(path);
        }
    }
    bail!("cannot find the file in data directory")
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

fn add_domain(set: &mut DomainSetBuilder, line: &str) -> Result<()> {
    let name = line.trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        !name.is_empty() && !name.contains(char::is_whitespace),
        "invalid domain"
    );
    if let Some(suffix) = name.strip_prefix("+.") {
        ensure!(!suffix.is_empty(), "empty suffix");
        set.suffix.insert(suffix.to_owned());
    } else if let Some(rest) = name.strip_prefix('.') {
        ensure!(!rest.is_empty(), "empty suffix");
        if rest.contains('*') {
            set.regex_patterns
                .push(format!(r"^.+\.{}$", wildcard_pattern(rest)?));
        } else {
            // Exact strict-subdomain suffix (`.example.org` matches `a.example.org`, not `example.org`).
            set.strict_suffix.insert(rest.to_owned());
        }
    } else if name.contains('*') {
        set.regex_patterns
            .push(format!("^{}$", wildcard_pattern(&name)?));
    } else {
        set.full.insert(name);
    }
    Ok(())
}

fn wildcard_pattern(name: &str) -> Result<String> {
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
    Ok(labels.join(r"\."))
}
