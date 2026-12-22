use std::collections::HashSet;

use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::Result;
use regex::{Regex, RegexSet};

use crate::DomainMatcher;

#[derive(Default)]
pub(crate) struct DomainSetBuilder {
    pub(crate) full: HashSet<String>,
    pub(crate) suffix: HashSet<String>,
    pub(crate) strict_suffix: HashSet<String>,
    pub(crate) keywords: Vec<String>,
    pub(crate) regex_patterns: Vec<String>,
}

fn shrink_str_set(set: HashSet<String>) -> HashSet<Box<str>> {
    let mut out: HashSet<Box<str>> = set.into_iter().map(String::into_boxed_str).collect();
    out.shrink_to_fit();
    out
}

impl DomainSetBuilder {
    pub(crate) fn build(self, mode: DomainMatcher) -> Result<DomainSet> {
        match mode {
            DomainMatcher::Compact => {
                let mut regexes = self
                    .regex_patterns
                    .iter()
                    .map(|p| Regex::new(p))
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                regexes.shrink_to_fit();
                let keywords: Box<[Box<str>]> = self
                    .keywords
                    .into_iter()
                    .map(String::into_boxed_str)
                    .collect();
                Ok(DomainSet {
                    full: shrink_str_set(self.full),
                    suffix: shrink_str_set(self.suffix),
                    strict_suffix: shrink_str_set(self.strict_suffix),
                    keywords,
                    regexes,
                    ac: None,
                    regex_set: None,
                    domain_lookup: lookup_domain_compact,
                })
            }
            DomainMatcher::Fast => {
                let ac = if self.keywords.is_empty() {
                    None
                } else {
                    Some(
                        AhoCorasick::builder()
                            .match_kind(MatchKind::Standard)
                            .build(&self.keywords)?,
                    )
                };
                let (regex_set, mut regexes, domain_lookup) = if self.regex_patterns.is_empty() {
                    (None, Vec::new(), lookup_domain_fast as DomainLookupFn)
                } else {
                    match RegexSet::new(&self.regex_patterns) {
                        Ok(set) => (Some(set), Vec::new(), lookup_domain_fast as DomainLookupFn),
                        Err(regex::Error::CompiledTooBig(_)) => {
                            let compiled = self
                                .regex_patterns
                                .iter()
                                .map(|p| Regex::new(p))
                                .collect::<std::result::Result<Vec<_>, _>>()?;
                            (
                                None,
                                compiled,
                                lookup_domain_fast_fallback_regex as DomainLookupFn,
                            )
                        }
                        Err(err) => return Err(err.into()),
                    }
                };
                regexes.shrink_to_fit();
                Ok(DomainSet {
                    full: shrink_str_set(self.full),
                    suffix: shrink_str_set(self.suffix),
                    strict_suffix: shrink_str_set(self.strict_suffix),
                    keywords: Box::default(),
                    regexes,
                    ac,
                    regex_set,
                    domain_lookup,
                })
            }
        }
    }
}

type DomainLookupFn = fn(&DomainSet, &str) -> bool;

pub(crate) struct DomainSet {
    full: HashSet<Box<str>>,
    suffix: HashSet<Box<str>>,
    strict_suffix: HashSet<Box<str>>,
    keywords: Box<[Box<str>]>,
    regexes: Vec<Regex>,
    #[cfg(test)]
    pub(crate) ac: Option<AhoCorasick>,
    #[cfg(not(test))]
    ac: Option<AhoCorasick>,
    #[cfg(test)]
    pub(crate) regex_set: Option<RegexSet>,
    #[cfg(not(test))]
    regex_set: Option<RegexSet>,
    domain_lookup: fn(&DomainSet, &str) -> bool,
}

impl DomainSet {
    #[inline]
    pub(crate) fn contains(&self, domain: &str) -> bool {
        (self.domain_lookup)(self, domain)
    }

    #[inline]
    fn matches_exact_or_suffix(&self, domain: &str) -> bool {
        if self.full.contains(domain) || self.suffix.contains(domain) {
            return true;
        }
        let mut rest = domain;
        while let Some((_, suffix)) = rest.split_once('.') {
            if self.suffix.contains(suffix) || self.strict_suffix.contains(suffix) {
                return true;
            }
            rest = suffix;
        }
        false
    }
}

fn lookup_domain_compact(set: &DomainSet, domain: &str) -> bool {
    set.matches_exact_or_suffix(domain)
        || set.keywords.iter().any(|k| domain.contains(&**k))
        || set.regexes.iter().any(|r| r.is_match(domain))
}

fn lookup_domain_fast(set: &DomainSet, domain: &str) -> bool {
    set.matches_exact_or_suffix(domain)
        || set.ac.as_ref().is_some_and(|ac| ac.is_match(domain))
        || set.regex_set.as_ref().is_some_and(|rs| rs.is_match(domain))
}

fn lookup_domain_fast_fallback_regex(set: &DomainSet, domain: &str) -> bool {
    set.matches_exact_or_suffix(domain)
        || set.ac.as_ref().is_some_and(|ac| ac.is_match(domain))
        || set.regexes.iter().any(|r| r.is_match(domain))
}
