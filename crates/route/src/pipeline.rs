//! Rules in the form in which connections are checked.
//!
//! The first matching rule decides, as in the configuration. Most rules are plain domains and
//! processes, so each list has an index that finds the first match of all of them at once; only the
//! rules in front of it are checked one by one. A rule that needs something unknown stops the walk
//! until the caller has looked it up, so nothing is looked up for a connection that is decided
//! without it.

use std::cell::Cell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context as _, Result};
use hashbrown::HashTable;
use regex::{RegexSet, RegexSetBuilder};

use crate::cache::{RouteCacheKey, coarse_now};
use crate::domain_set::{Labels, hash_name};
use crate::predicate::prepare_flow;
use crate::{Context, Entry, Flow, Load, MatchOutcome, OwnerLookup, Pattern, Predicate, Router, Rule, RuleInfo};

/// No rule.
const NONE: usize = usize::MAX;

/// A list of rules and its index. All numbers are positions in `entries`.
pub(crate) struct Block {
    pub(crate) entries: Box<[Entry]>,
    /// The rules that are not in an index.
    pub(crate) rest: Box<[usize]>,
    domains: DomainIndex,
    processes: ProcessIndex,
}

impl Block {
    pub(crate) fn new(entries: Vec<Entry>) -> Self {
        let mut domains = DomainIndex::default();
        let mut processes = ProcessIndexBuilder::default();
        let mut rest = Vec::new();
        for (index, (rule, _)) in entries.iter().enumerate() {
            match rule {
                Rule::Static(Predicate::Domain(name)) => domains.add(name, index, NONE),
                Rule::Static(Predicate::Suffix(name)) => domains.add(name, NONE, index),
                Rule::Static(Predicate::Process { path, pattern }) => {
                    processes.add(*path, pattern, index);
                }
                _ => rest.push(index),
            }
        }
        let processes = processes.build(&mut rest);
        rest.sort_unstable();
        Self {
            entries: entries.into(),
            rest: rest.into(),
            domains,
            processes,
        }
    }

    /// The first `DOMAIN` or `DOMAIN-SUFFIX` rule that matches.
    pub(crate) fn domain_hit(&self, flow: &Flow<'_>) -> usize {
        flow.domain
            .map_or(NONE, |domain| self.domains.first(domain, flow.labels))
    }
}

#[derive(Default)]
struct DomainIndex(HashTable<IndexedName>);

struct IndexedName {
    name: Box<str>,
    exact: usize,
    suffix: usize,
}

impl DomainIndex {
    fn add(&mut self, name: &str, exact: usize, suffix: usize) {
        let rule = self
            .0
            .entry(hash_name(name), |e| *e.name == *name, |e| hash_name(&e.name))
            .or_insert_with(|| IndexedName {
                name: name.into(),
                exact: NONE,
                suffix: NONE,
            })
            .into_mut();
        rule.exact = rule.exact.min(exact);
        rule.suffix = rule.suffix.min(suffix);
    }

    fn first(&self, domain: &str, labels: &Labels) -> usize {
        if self.0.is_empty() {
            return NONE;
        }
        let mut first = NONE;
        for (start, hash) in labels.iter() {
            let name = &domain[start..];
            if let Some(rule) = self.0.find(hash, |e| *e.name == *name) {
                first = first.min(rule.suffix);
                if start == 0 {
                    first = first.min(rule.exact);
                }
            }
        }
        first
    }
}

/// `PROCESS-NAME` or `PROCESS-PATH` rules.
#[derive(Default)]
struct ProcessPatterns {
    /// In lower case.
    exact: HashMap<Box<str>, usize>,
    regexes: Option<(RegexSet, Box<[usize]>)>,
}

impl ProcessPatterns {
    fn first(&self, value: Option<&str>) -> usize {
        let Some(value) = value else {
            return NONE;
        };
        let exact = if self.exact.is_empty() {
            None
        } else if value.bytes().any(|b| b.is_ascii_uppercase()) {
            self.exact.get(value.to_ascii_lowercase().as_str())
        } else {
            self.exact.get(value)
        };
        let regex = self.regexes.as_ref().and_then(|(set, rules)| {
            set.is_match(value)
                .then(|| set.matches(value).iter().next().map(|i| rules[i]))?
        });
        exact.copied().unwrap_or(NONE).min(regex.unwrap_or(NONE))
    }
}

struct ProcessIndex {
    /// The first of these rules, whether it matches or not.
    first: usize,
    names: ProcessPatterns,
    paths: ProcessPatterns,
}

#[derive(Default)]
struct ProcessIndexBuilder {
    /// Names, then paths.
    exact: [HashMap<Box<str>, usize>; 2],
    regexes: [Vec<(String, usize)>; 2],
}

impl ProcessIndexBuilder {
    fn add(&mut self, path: bool, pattern: &Pattern, index: usize) {
        let kind = usize::from(path);
        match pattern {
            Pattern::Exact(value) => {
                self.exact[kind]
                    .entry(value.to_ascii_lowercase().into())
                    .or_insert(index);
            }
            Pattern::Regex(regex) => self.regexes[kind].push((regex.as_str().to_owned(), index)),
        }
    }

    /// Expressions that are too large together are checked one by one.
    fn build(self, rest: &mut Vec<usize>) -> ProcessIndex {
        let mut first = NONE;
        let [names, paths] = std::array::from_fn(|kind| {
            let exact = self.exact[kind].clone();
            let (patterns, rules): (Vec<_>, Vec<_>) = self.regexes[kind].iter().cloned().unzip();
            let regexes = if patterns.is_empty() {
                None
            } else {
                match RegexSetBuilder::new(patterns).case_insensitive(true).build() {
                    Ok(set) => Some((set, rules.into_boxed_slice())),
                    Err(_) => {
                        rest.extend(rules);
                        None
                    }
                }
            };
            let regex_rules = regexes.iter().flat_map(|(_, rules)| rules.iter());
            first = exact.values().chain(regex_rules).copied().fold(first, usize::min);
            ProcessPatterns { exact, regexes }
        });
        ProcessIndex { first, names, paths }
    }
}

/// What a lookup found out about the local socket of a connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Owner {
    /// An Android process name can differ from the basename of its executable.
    pub name: Option<String>,
    pub path: Option<PathBuf>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mark: Option<u32>,
}

/// The next thing to do for a connection.
pub enum Step {
    /// The target and its rule.
    Matched(String, Arc<RuleInfo>),
    /// Look these up, then call [`Evaluation::set_owner`].
    Owner(OwnerLookup),
    /// Detect the application protocol, then call [`Evaluation::set_protocol`].
    Protocol,
    /// Run this, then go on. It only happens once for each data.
    Load(Load),
    /// Look the domain up, then call [`Evaluation::set_ip`].
    Resolve,
    /// No rule matches.
    End,
}

/// One connection on its way through the rules.
pub struct Evaluation<'a> {
    router: &'a Router,
    ctx: &'a Context,
    domain: Option<std::borrow::Cow<'a, str>>,
    labels: Labels,
    ip: Option<IpAddr>,
    resolved: bool,
    asn: Cell<Option<Option<u32>>>,
    load: Cell<Option<Load>>,
    /// A script decided something, and its decisions are not cached.
    scripted: bool,
    owner: Owner,
    known: OwnerLookup,
    protocol: Option<Option<&'static str>>,
    /// The lists being checked, each in a `SUB-RULE` of the one before.
    lists: Vec<Position<'a>>,
    cache_key: Option<(RouteCacheKey, Instant)>,
    check_cache: bool,
}

struct Position<'a> {
    block: &'a Block,
    /// The next one of `Block::rest`.
    next: usize,
    domain: usize,
    /// `None` until the process is known.
    process: Option<usize>,
}

impl Router {
    /// Check the rules for a connection of whose owner only `known` is known.
    pub fn evaluate<'a>(
        &'a self,
        ctx: &'a Context,
        owner: Owner,
        known: OwnerLookup,
    ) -> Evaluation<'a> {
        let (domain, ip) = prepare_flow(ctx);
        Evaluation {
            router: self,
            ctx,
            labels: domain.as_deref().map(Labels::new).unwrap_or_default(),
            domain,
            ip,
            resolved: false,
            asn: Cell::new(None),
            load: Cell::new(None),
            scripted: false,
            owner,
            known,
            protocol: ctx.origin.protocol.map(Some),
            lists: Vec::new(),
            cache_key: None,
            check_cache: self.cache.is_some(),
        }
    }
}

impl<'a> Evaluation<'a> {
    /// The domain to look up for [`Step::Resolve`].
    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    pub fn into_owner(self) -> Owner {
        self.owner
    }

    /// `owner` is the result of a lookup of `known`.
    pub fn set_owner(&mut self, known: OwnerLookup, owner: Owner) {
        if known.process {
            (self.owner.name, self.owner.path) = (owner.name, owner.path);
        }
        if known.uid {
            self.owner.uid = owner.uid;
        }
        if known.gid {
            self.owner.gid = owner.gid;
        }
        if known.mark {
            self.owner.mark = owner.mark;
        }
        self.known = self.known | known;
        self.check_cache = self.router.cache.is_some() && !self.resolved;
    }

    /// `None` if it was not recognized.
    pub fn set_protocol(&mut self, protocol: Option<&'static str>) {
        self.protocol = Some(protocol);
        self.check_cache = self.router.cache.is_some() && !self.resolved;
    }

    pub fn protocol(&self) -> Option<&'static str> {
        self.protocol.flatten()
    }

    pub fn set_ip(&mut self, ip: Option<IpAddr>) {
        self.resolved = true;
        self.ip = ip.map(|ip| ip.to_canonical());
        self.asn.set(None);
        // The answer can change.
        self.cache_key = None;
    }

    pub fn step(&mut self) -> Result<Step> {
        if std::mem::take(&mut self.check_cache)
            && let Some(cache) = &self.router.cache
        {
            let now = coarse_now();
            let domain = self.domain.as_deref();
            let key = cache.build_key(self.ctx, domain, self.ip, &self.owner, self.known, self.protocol);
            if let Some((target, info)) = cache.get(&key, now) {
                return Ok(Step::Matched(target, info));
            }
            self.cache_key = Some((key, now));
        }
        let router = self.router;
        let flow = Flow {
            ctx: self.ctx,
            owner: &self.owner,
            known: self.known,
            protocol: self.protocol,
            domain: self.domain.as_deref(),
            labels: &self.labels,
            ip: self.ip,
            resolved: self.resolved,
            asn: &self.asn,
            load: &self.load,
        };
        let enter = |block: &'a Block| Position {
            block,
            next: 0,
            domain: block.domain_hit(&flow),
            process: (block.processes.first == NONE).then_some(NONE),
        };
        if self.lists.is_empty() {
            self.lists.push(enter(&router.rules));
        }
        while let Some(at) = self.lists.last_mut() {
            let block = at.block;
            let next = block.rest.get(at.next).copied().unwrap_or(NONE);
            let mut first = next.min(at.domain);
            let process = match at.process {
                Some(process) => process,
                None if block.processes.first > first => NONE,
                None if !flow.known.process => {
                    return Ok(Step::Owner(OwnerLookup {
                        process: true,
                        ..Default::default()
                    }));
                }
                None => {
                    let path = flow.owner.path.as_deref().and_then(Path::to_str);
                    let name = flow.owner.name.as_deref();
                    let names = block.processes.names.first(name);
                    *at.process.insert(names.min(block.processes.paths.first(path)))
                }
            };
            first = first.min(process);
            if first == NONE {
                self.lists.pop();
                continue;
            }
            let (rule, info) = &block.entries[first];
            if first == next {
                if let Rule::Static(condition) | Rule::Sub(condition, _) = rule {
                    flow.load.take();
                    match condition.eval(&flow, true) {
                        MatchOutcome::Matched => {}
                        MatchOutcome::NotMatched => {
                            at.next += 1;
                            continue;
                        }
                        // The same rule is checked again afterwards. Data comes first, because it is
                        // only loaded once and can make the rest unnecessary.
                        MatchOutcome::Need(need) if need.data => {
                            return Ok(Step::Load(flow.load.take().context("no data to load")?));
                        }
                        MatchOutcome::Need(need) if need.owner.any() => {
                            return Ok(Step::Owner(need.owner));
                        }
                        MatchOutcome::Need(need) if need.protocol => return Ok(Step::Protocol),
                        MatchOutcome::Need(_) => return Ok(Step::Resolve),
                    }
                }
                if let Rule::Script(function) = rule {
                    // A script sees everything that some rule asks for.
                    let missing = router.lookup.without(flow.known);
                    if missing.any() {
                        return Ok(Step::Owner(missing));
                    }
                    if flow.protocol.is_none() {
                        return Ok(Step::Protocol);
                    }
                    at.next += 1;
                    self.scripted = true;
                    let scripts = router.scripts.as_ref().context("missing Lua runtime")?;
                    if let Some(target) = scripts.select(function, &flow, &info.target)? {
                        return Ok(Step::Matched(target, info.clone()));
                    }
                    continue;
                }
                at.next += 1;
                if let Rule::Sub(_, rules) = rule {
                    let list = enter(rules);
                    self.lists.push(list);
                    continue;
                }
            }
            // Without a script, the same rules decide every connection with this key.
            if let (Some(cache), Some((key, now))) = (&router.cache, self.cache_key.take())
                && !self.scripted
            {
                cache.insert(key, &info.target, info.clone(), now);
            }
            return Ok(Step::Matched(info.target.clone(), info.clone()));
        }
        Ok(Step::End)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small and repeatable.
    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 16) as usize % n
        }
        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len())]
        }
    }

    const HOSTS: &[&str] = &[
        "a.test", "b.a.test", "ba.test", "c.b.a.test", "test", "x.org", "www.x.org", "192.0.2.1",
        "A.Test.",
    ];
    const DOMAINS: &[&str] = &["a.test", "b.a.test", "test", "x.org", "org", "a", "est"];

    fn condition(random: &mut Random, depth: usize) -> String {
        match random.below(if depth == 0 { 15 } else { 12 }) {
            0 | 1 => format!("DOMAIN,{}", random.pick(DOMAINS)),
            2 | 3 => format!("DOMAIN-SUFFIX,{}", random.pick(DOMAINS)),
            4 => format!("DOMAIN-KEYWORD,{}", random.pick(&["a.t", "org"])),
            5 => format!("PROCESS-NAME,{}", random.pick(&["curl", "Wget", "ssh"])),
            6 => format!("PROCESS-NAME-REGEX,{}", random.pick(&["^CU", "get$", "s"])),
            7 => format!("PROCESS-PATH,/usr/bin/{}", random.pick(&["curl", "ssh"])),
            8 => format!("UID,{}", random.pick(&["0", "1000", "1000-2000"])),
            9 => format!("{},{}", random.pick(&["GID", "FWMARK"]), random.pick(&["7", "100"])),
            10 => format!(
                "DST-IP-CIDR,{}{}",
                random.pick(&["192.0.2.0/24", "198.51.100.0/24"]),
                random.pick(&["", ",no-resolve"])
            ),
            11 => format!("PROTOCOL,{}", random.pick(&["tls", "http/ssh"])),
            12 => format!("DST-PORT,{}", random.pick(&["80", "443"])),
            13 => format!("NOT,(({}))", condition(random, depth + 1)),
            _ => {
                let kind = random.pick(&["AND", "OR"]);
                let [a, b] = std::array::from_fn(|_| condition(random, depth + 1));
                format!("{kind},(({a}),({b}))")
            }
        }
    }

    fn rules(random: &mut Random, count: usize, target: &str) -> Vec<String> {
        (0..count)
            .map(|index| {
                let rule = condition(random, 0);
                match rule.strip_suffix(",no-resolve") {
                    Some(rule) => format!("{rule},{target}{index},no-resolve"),
                    None => format!("{rule},{target}{index}"),
                }
            })
            .collect()
    }

    /// Every rule in order, with everything known from the start.
    fn one_by_one<'a>(
        rules: &'a Block,
        flow: &mut Flow<'_>,
        answer: Option<IpAddr>,
        resolved: &mut bool,
    ) -> Option<&'a str> {
        for (rule, info) in &rules.entries {
            let (Rule::Static(condition) | Rule::Sub(condition, _)) = rule else {
                unreachable!()
            };
            let mut outcome = condition.eval(flow, true);
            if let MatchOutcome::Need(need) = outcome {
                assert!(!need.owner.any() && !need.protocol);
                (flow.ip, flow.resolved, *resolved) = (answer, true, true);
                outcome = condition.eval(flow, true);
            }
            if outcome != MatchOutcome::Matched {
                continue;
            }
            match rule {
                Rule::Sub(_, rules) => {
                    if let Some(target) = one_by_one(rules, flow, answer, resolved) {
                        return Some(target);
                    }
                }
                _ => return Some(&info.target),
            }
        }
        None
    }

    #[test]
    fn decides_like_the_rules_one_by_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let (mut without_owner, mut with_owner, mut cached) = (0, 0, 0);
        let (mut without_protocol, mut with_protocol) = (0, 0);
        for round in 0..400 {
            let sub = rules(&mut random, 6, "s");
            std::fs::write(dir.path().join("sub.list"), sub.join("\n")).unwrap();
            let mut lines = rules(&mut random, 12, "t");
            lines.insert(random.below(12), format!("SUB-RULE,({}),sub", condition(&mut random, 1)));
            if lines.iter().any(|line| line.starts_with("SUB-RULE") && line.contains("no-resolve")) {
                continue;
            }
            let perf = crate::RoutePerf {
                route_cache_max: if round % 2 == 0 { 64 } else { 0 },
                ..Default::default()
            };
            let router = Router::new_with_perf(&lines, dir.path(), perf).unwrap();
            for _ in 0..60 {
                let name = random.pick(&["curl", "wget", "SSH", ""]);
                let owner = Owner {
                    name: (!name.is_empty()).then(|| name.to_owned()),
                    path: (!name.is_empty()).then(|| format!("/usr/bin/{name}").into()),
                    uid: [None, Some(0), Some(1000)][random.below(3)],
                    gid: [None, Some(7), Some(100)][random.below(3)],
                    mark: [None, Some(7)][random.below(2)],
                };
                let ctx = Context {
                    host: random.pick(HOSTS).into(),
                    ip: None,
                    source: "127.0.0.1:50000".parse().unwrap(),
                    port: [80, 443][random.below(2)],
                    inbound: "in".into(),
                    user: None,
                    user_id: None,
                    network: "tcp".into(),
                    process: None,
                    origin: Default::default(),
                };
                let answer: Option<IpAddr> =
                    [None, "192.0.2.9".parse().ok(), "198.51.100.9".parse().ok()][random.below(3)];

                let protocol = [None, Some("tls"), Some("ssh")][random.below(3)];

                let (domain, ip) = prepare_flow(&ctx);
                let mut flow = Flow {
                    ctx: &ctx,
                    owner: &owner,
                    known: OwnerLookup::ALL,
                    protocol: Some(protocol),
                    load: &Cell::new(None),
                    labels: &domain.as_deref().map(Labels::new).unwrap_or_default(),
                    domain: domain.as_deref(),
                    ip,
                    resolved: false,
                    asn: &Cell::new(None),
                };
                let mut resolves = false;
                let expected = one_by_one(&router.rules, &mut flow, answer, &mut resolves);

                let mut evaluation =
                    router.evaluate(&ctx, Owner::default(), OwnerLookup::default());
                let mut looked_up = OwnerLookup::default();
                let (mut detected, mut resolved) = (false, false);
                let target = loop {
                    match evaluation.step().unwrap() {
                        Step::Matched(target, _) => break Some(target),
                        Step::End => break None,
                        Step::Owner(need) => {
                            assert!(need.any() && !(need & looked_up).any(), "asked twice");
                            looked_up = looked_up | need;
                            evaluation.set_owner(need, owner.clone());
                        }
                        Step::Protocol => {
                            assert!(!std::mem::replace(&mut detected, true), "detected twice");
                            evaluation.set_protocol(protocol);
                        }
                        Step::Load(load) => load.run().unwrap(),
                        Step::Resolve => {
                            assert!(!std::mem::replace(&mut resolved, true), "resolved twice");
                            evaluation.set_ip(answer);
                        }
                    }
                };
                assert_eq!(target.as_deref(), expected, "{lines:#?} {sub:#?} {ctx:?} {owner:?}");
                assert_eq!(resolved, resolves, "{lines:#?} {sub:#?} {ctx:?} {owner:?}");
                *if detected { &mut with_protocol } else { &mut without_protocol } += 1;
                *if looked_up.any() { &mut with_owner } else { &mut without_owner } += 1;
            }
            cached += router.cache_metrics().2;
        }
        assert!(without_owner > 1000 && with_owner > 1000 && cached > 1000);
        assert!(without_protocol > 1000 && with_protocol > 1000);
    }

    #[test]
    fn asks_only_for_what_can_still_decide() {
        let rules = [
            "DOMAIN,early.test,A",
            "AND,((DST-PORT,80),(UID,1000)),B",
            "PROCESS-NAME,curl,C",
            "DOMAIN-SUFFIX,late.test,D",
            "AND,((DST-IP-CIDR,192.0.2.0/24),(PROTOCOL,ssh),(DST-PORT,22)),G",
            "AND,((PROTOCOL,ssh),(UID,1)),G",
            "DST-IP-CIDR,192.0.2.0/24,E",
            "MATCH,F",
        ];
        let router = Router::new(&rules.map(str::to_owned), Path::new(".")).unwrap();
        let steps = |host: &str, port: u16, protocol| {
            let ctx = Context {
                host: host.into(),
                ip: None,
                source: "127.0.0.1:50000".parse().unwrap(),
                port,
                inbound: String::new(),
                user: None,
                user_id: None,
                network: "tcp".into(),
                process: None,
                origin: Default::default(),
            };
            let mut evaluation = router.evaluate(&ctx, Owner::default(), OwnerLookup::default());
            let mut steps = String::new();
            loop {
                match evaluation.step().unwrap() {
                    Step::Matched(target, _) => return steps + &target,
                    Step::End => return steps,
                    Step::Owner(need) => {
                        steps += if need.process { "process " } else { "uid " };
                        evaluation.set_owner(need, Owner::default());
                    }
                    Step::Protocol => {
                        steps += "protocol ";
                        evaluation.set_protocol(protocol);
                    }
                    Step::Load(_) => unreachable!(),
                    Step::Resolve => {
                        steps += "dns ";
                        evaluation.set_ip("192.0.2.1".parse().ok());
                    }
                }
            }
        };
        assert_eq!(steps("early.test", 80, None), "A");
        assert_eq!(steps("www.late.test", 443, None), "process D");
        assert_eq!(steps("www.late.test", 80, None), "uid process D");
        // The owner comes before the protocol, and settles the rule.
        assert_eq!(steps("other.test", 443, None), "process uid dns E");
        // The protocol comes before DNS.
        assert_eq!(steps("other.test", 22, Some("tls")), "process protocol dns E");
        assert_eq!(steps("other.test", 22, Some("ssh")), "process protocol dns G");
    }

    #[test]
    fn a_decision_without_the_protocol_holds_for_every_protocol() {
        let rules = ["DOMAIN,early.test,A", "PROTOCOL,ssh,B", "MATCH,C"].map(str::to_owned);
        let perf = crate::RoutePerf { route_cache_max: 16, ..Default::default() };
        let router = Router::new_with_perf(&rules, Path::new("."), perf).unwrap();
        for (host, protocol, expected) in [
            ("early.test", None, "A"),
            ("early.test", None, "A"),
            ("late.test", Some("ssh"), "protocol B"),
            ("late.test", None, "protocol C"),
            ("late.test", Some("tls"), "protocol C"),
            ("late.test", Some("ssh"), "protocol B"),
        ] {
            let ctx = Context {
                host: host.into(),
                ip: None,
                source: "127.0.0.1:50000".parse().unwrap(),
                port: 443,
                inbound: String::new(),
                user: None,
                user_id: None,
                network: "tcp".into(),
                process: None,
                origin: Default::default(),
            };
            let mut evaluation = router.evaluate(&ctx, Owner::default(), OwnerLookup::default());
            let mut steps = "";
            let target = loop {
                match evaluation.step().unwrap() {
                    Step::Matched(target, _) => break target,
                    Step::Protocol => {
                        steps = "protocol ";
                        evaluation.set_protocol(protocol);
                    }
                    _ => unreachable!(),
                }
            };
            assert_eq!(format!("{steps}{target}"), expected, "{host} {protocol:?}");
        }
        // The second `early.test` and the second `ssh`.
        assert_eq!(router.cache_metrics().2, 2);
    }
}
