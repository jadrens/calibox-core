use std::collections::HashMap;
use std::net::IpAddr;
use std::str::RSplit;
use std::sync::Arc;

use parking_lot::RwLock;

/// What the conditions of a rule can refer to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleScope {
    /// The queried name.
    Domain,
    /// The queried name and one address of its answer.
    Answer,
}

/// The index of the first rule that matches a name and an address. Without an address, only rules
/// that match the name whatever its address count.
pub type RuleMatcher = Arc<dyn Fn(&str, Option<IpAddr>) -> Option<usize> + Send + Sync>;

/// Compiles route rules without a target. The rule language belongs to the caller.
pub type CompileRules<'a> = &'a dyn Fn(RuleScope, &[String]) -> anyhow::Result<RuleMatcher>;

/// A list of rules that can be compiled again when the files it refers to change.
#[derive(Clone, Default)]
pub(crate) struct RuleFilter {
    rules: Arc<Vec<String>>,
    /// Shared by all clones, so that a reload takes effect everywhere.
    matcher: Arc<RwLock<Option<RuleMatcher>>>,
}

impl RuleFilter {
    pub(crate) fn new(rules: Vec<String>) -> Self {
        Self {
            rules: Arc::new(rules),
            matcher: Arc::default(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(crate) fn compile(
        &self,
        scope: RuleScope,
        compile: CompileRules<'_>,
    ) -> anyhow::Result<Option<RuleMatcher>> {
        (!self.is_empty())
            .then(|| compile(scope, &self.rules))
            .transpose()
    }

    pub(crate) fn install(&self, matcher: Option<RuleMatcher>) {
        *self.matcher.write() = matcher;
    }

    pub(crate) fn first_match(&self, host: &str, ip: Option<IpAddr>) -> Option<usize> {
        self.matcher.read().as_ref()?(host, ip)
    }
}

/// `fake-ip-filter`: name patterns such as `+.lan`, and domain rules such as `GEOSITE,cn`.
#[derive(Clone, Default)]
pub(crate) struct NameFilter {
    patterns: Arc<FakeIpFilter>,
    pub(crate) rules: RuleFilter,
}

impl NameFilter {
    pub(crate) fn new(entries: Vec<String>) -> Result<Self, String> {
        // A comma cannot occur in a name pattern.
        let (rules, patterns): (Vec<_>, Vec<_>) =
            entries.into_iter().partition(|entry| entry.contains(','));
        Ok(Self {
            patterns: Arc::new(FakeIpFilter::new(&patterns)?),
            rules: RuleFilter::new(rules),
        })
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        self.patterns.matches(name) || self.rules.first_match(name, None).is_some()
    }
}

/// A trie keyed by DNS labels from right to left. A suffix match can stop
/// at its node, while an exact match must consume the entire name.
#[derive(Default, Debug)]
pub(crate) struct FakeIpFilter {
    children: HashMap<String, Self>,
    exact: bool,
    suffix: bool,
}

impl FakeIpFilter {
    pub(crate) fn new(patterns: &[String]) -> Result<Self, String> {
        let mut root = Self::default();
        for (index, pattern) in patterns.iter().enumerate() {
            let rule = without_root_dot(pattern);
            let suffix = rule.strip_prefix("+.");
            let name = suffix.unwrap_or(rule);
            validate(name, true)
                .map_err(|reason| format!("fake-ip-filter[{index}] {pattern:?}: {reason}"))?;

            let mut node = &mut root;
            for label in name.rsplit('.') {
                node = node.children.entry(label.to_ascii_lowercase()).or_default();
            }
            if suffix.is_some() {
                node.suffix = true;
            } else {
                node.exact = true;
            }
        }
        Ok(root)
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        if self.children.is_empty() {
            return false;
        }
        let name = without_root_dot(name);
        // Validate even the labels that a suffix match would skip.
        if validate(name, false).is_err() {
            return false;
        }
        let lowercase;
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            lowercase = name.to_ascii_lowercase();
            lowercase.as_str()
        } else {
            name
        };
        self.matches_labels(name.rsplit('.'))
    }

    fn matches_labels(&self, mut labels: RSplit<'_, char>) -> bool {
        if self.suffix {
            return true;
        }
        let Some(label) = labels.next() else {
            return self.exact;
        };
        // A literal branch can fail deeper in the trie, so also try '*'.
        [label, "*"].into_iter().any(|key| {
            self.children
                .get(key)
                .is_some_and(|child| child.matches_labels(labels.clone()))
        })
    }
}

fn without_root_dot(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

fn validate(name: &str, allow_star: bool) -> Result<(), &'static str> {
    if name.len() > 253 {
        return Err("name exceeds 253 bytes");
    }
    if name.parse::<IpAddr>().is_ok() {
        return Err("IP literals are not hostnames");
    }
    for label in name.split('.') {
        if allow_star && label == "*" {
            continue;
        }
        if label.is_empty() || label.len() > 63 {
            return Err("each label must contain 1 to 63 bytes");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("a label cannot start or end with a hyphen");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("invalid hostname character or misplaced wildcard");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::FakeIpFilter;

    fn filter(patterns: &[&str]) -> FakeIpFilter {
        let rules: Vec<_> = patterns.iter().map(|s| s.to_string()).collect();
        FakeIpFilter::new(&rules).unwrap()
    }

    #[test]
    fn empty_filter_never_matches() {
        assert!(!FakeIpFilter::default().matches("host"));
        assert!(!filter(&[]).matches("host.example.org."));
    }

    #[test]
    fn exact_names_ignore_case_and_one_root_dot() {
        let rules = filter(&["NAS-01.Lan.", "_ldap._tcp.dc_1", "localhost"]);
        for name in ["nas-01.lan", "Nas-01.LAN.", "_LDAP._tcp.DC_1.", "LOCALHOST"] {
            assert!(rules.matches(name), "{name}");
        }
        for name in [
            "nas-01",
            "x.nas-01.lan",
            "xnas-01.lan",
            "nas-01.lan..",
            "nas-01.lan.org",
        ] {
            assert!(!rules.matches(name), "{name}");
        }
    }

    #[test]
    fn lone_star_matches_only_single_label_names() {
        let rules = filter(&["*"]);
        assert!(rules.matches("printer"));
        assert!(rules.matches("NAS_1."));
        assert!(!rules.matches("printer.lan"));
        assert!(!rules.matches("."));
    }

    #[test]
    fn each_star_consumes_exactly_one_label() {
        let rules = filter(&["*.Example.Org.", "foo.*.org", "*.*.local"]);
        for name in ["www.example.org", "FOO.a.ORG.", "_http._tcp.local"] {
            assert!(rules.matches(name), "{name}");
        }
        for name in [
            "example.org",
            "a.b.example.org",
            "foo.org",
            "foo.a.b.org",
            "foo.a.org.net",
            "a.local",
        ] {
            assert!(!rules.matches(name), "{name}");
        }
    }

    #[test]
    fn suffix_includes_apex_and_respects_label_boundaries() {
        let rules = filter(&["+.Example.ORG."]);
        for name in ["example.org", "A.EXAMPLE.ORG.", "a.b.c.example.org"] {
            assert!(rules.matches(name), "{name}");
        }
        for name in ["org", "badexample.org", "example.org.net", "a.example.orgx"] {
            assert!(!rules.matches(name), "{name}");
        }
    }

    #[test]
    fn overlapping_branches_and_duplicates_preserve_all_matches() {
        let rules = filter(&[
            "a.dev.lan",
            "b.*.lan",
            "DEV.LAN.",
            "dev.lan",
            "+.site.lan",
            "site.lan",
        ]);
        for name in [
            "a.dev.lan",
            "b.dev.lan",
            "dev.lan",
            "site.lan",
            "c.site.lan",
        ] {
            assert!(rules.matches(name), "{name}");
        }
        assert!(!rules.matches("c.dev.lan"));
        assert!(!rules.matches("a.other.lan"));
    }

    #[test]
    fn invalid_rule_rejects_the_entire_list_and_reports_its_index() {
        for bad in [
            "",
            ".",
            "..",
            ".lan",
            "foo..lan",
            "lan..",
            "+",
            "+.",
            "+..lan",
            "foo.+.lan",
            "+.+.lan",
            "+foo.lan",
            "foo+.lan",
            "*foo",
            "foo*",
            "f*o",
            "**.lan",
            " host",
            "host ",
            "a.\tlan",
            "a\nb",
            "foo/bar",
            "a:53",
            "a\0b",
            "a?.lan",
            "-foo.lan",
            "foo-.lan",
            "本地",
            "127.0.0.1",
            "192.168.0.1.",
            "+.10.0.0.1",
            "::1",
            "2001:db8::1",
            "[::1]",
        ] {
            let err = FakeIpFilter::new(&["good.lan".into(), bad.into()]).unwrap_err();
            assert!(err.contains("fake-ip-filter[1]"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn invalid_queries_cannot_bypass_validation_via_wildcards_or_suffixes() {
        let rules = filter(&["*", "+.lan", "*.*.*.*"]);
        for name in [
            "",
            ".",
            ".lan",
            "a..lan",
            "a.lan..",
            " a.lan",
            "x/.lan",
            "*",
            "+.lan",
            "127.0.0.1.",
            "::1",
        ] {
            assert!(!rules.matches(name), "{name:?}");
        }
        assert!(!rules.matches(&format!("{}.lan", "x".repeat(64))));
    }

    #[test]
    fn dns_length_limits_exclude_the_optional_root_dot() {
        let label = "x".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "y".repeat(61));
        assert_eq!(max.len(), 253);
        assert!(filter(&[&max]).matches(&format!("{max}.")));
        assert!(filter(&[&format!("{max}.")]).matches(&max));
        for bad in [format!("{label}x"), format!("{max}y")] {
            assert!(FakeIpFilter::new(std::slice::from_ref(&bad)).is_err());
            assert!(!filter(&["*", "*.*.*.*"]).matches(&bad));
        }
    }
}
