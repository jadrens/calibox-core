use std::collections::HashSet;

use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::Result;
use hashbrown::HashTable;
use regex::{Regex, RegexSet};
use smallvec::SmallVec;

use crate::DomainMatcher;

#[derive(Default)]
pub(crate) struct DomainSetBuilder {
    pub(crate) full: HashSet<String>,
    pub(crate) suffix: HashSet<String>,
    pub(crate) strict_suffix: HashSet<String>,
    pub(crate) keywords: Vec<String>,
    pub(crate) regex_patterns: Vec<String>,
}

/// Backwards, so that one pass over a domain also gives the hashes of its suffixes. The tables only
/// hold names of the configuration, so nobody else can make them collide.
#[derive(Clone, Copy)]
struct NameHash(u64);

impl NameHash {
    const NEW: Self = Self(0xcbf2_9ce4_8422_2325);

    fn add(&mut self, byte: u8) {
        self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }

    fn finish(self) -> u64 {
        let mixed = (self.0 ^ (self.0 >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        mixed ^ (mixed >> 29)
    }
}

pub(crate) fn hash_name(name: &str) -> u64 {
    let mut hash = NameHash::NEW;
    name.bytes().rev().for_each(|byte| hash.add(byte));
    hash.finish()
}

/// The start and the hash of a domain and of each of its parent domains, shortest first.
#[derive(Default)]
pub(crate) struct Labels(SmallVec<[(u32, u64); 8]>);

impl Labels {
    pub(crate) fn new(domain: &str) -> Self {
        let mut labels = SmallVec::new();
        let mut hash = NameHash::NEW;
        for (index, byte) in domain.bytes().enumerate().rev() {
            if byte == b'.' {
                labels.push((index as u32 + 1, hash.finish()));
            }
            hash.add(byte);
        }
        labels.push((0, hash.finish()));
        Self(labels)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (usize, u64)> {
        self.0.iter().map(|&(start, hash)| (start as usize, hash))
    }
}

struct NameSet(HashTable<Box<str>>);

impl NameSet {
    fn new(names: HashSet<String>) -> Self {
        let mut table = HashTable::with_capacity(names.len());
        for name in names {
            table.insert_unique(hash_name(&name), name.into_boxed_str(), |name| hash_name(name));
        }
        Self(table)
    }

    fn contains(&self, name: &str, hash: u64) -> bool {
        !self.0.is_empty() && self.0.find(hash, |entry| **entry == *name).is_some()
    }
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
                    full: NameSet::new(self.full),
                    suffix: NameSet::new(self.suffix),
                    strict_suffix: NameSet::new(self.strict_suffix),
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
                    full: NameSet::new(self.full),
                    suffix: NameSet::new(self.suffix),
                    strict_suffix: NameSet::new(self.strict_suffix),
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

type DomainLookupFn = fn(&DomainSet, &str, &Labels) -> bool;

pub(crate) struct DomainSet {
    full: NameSet,
    suffix: NameSet,
    strict_suffix: NameSet,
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
    domain_lookup: DomainLookupFn,
}

impl DomainSet {
    #[cfg(test)]
    pub(crate) fn contains(&self, domain: &str) -> bool {
        self.matches(domain, &Labels::new(domain))
    }

    /// `labels` are those of `domain`.
    #[inline]
    pub(crate) fn matches(&self, domain: &str, labels: &Labels) -> bool {
        (self.domain_lookup)(self, domain, labels)
    }

    #[inline]
    fn matches_exact_or_suffix(&self, domain: &str, labels: &Labels) -> bool {
        labels.iter().any(|(start, hash)| {
            let name = &domain[start..];
            let other = if start == 0 { &self.full } else { &self.strict_suffix };
            self.suffix.contains(name, hash) || other.contains(name, hash)
        })
    }
}

fn lookup_domain_compact(set: &DomainSet, domain: &str, labels: &Labels) -> bool {
    set.matches_exact_or_suffix(domain, labels)
        || set.keywords.iter().any(|k| domain.contains(&**k))
        || set.regexes.iter().any(|r| r.is_match(domain))
}

fn lookup_domain_fast(set: &DomainSet, domain: &str, labels: &Labels) -> bool {
    set.matches_exact_or_suffix(domain, labels)
        || set.ac.as_ref().is_some_and(|ac| ac.is_match(domain))
        || set.regex_set.as_ref().is_some_and(|rs| rs.is_match(domain))
}

fn lookup_domain_fast_fallback_regex(set: &DomainSet, domain: &str, labels: &Labels) -> bool {
    set.matches_exact_or_suffix(domain, labels)
        || set.ac.as_ref().is_some_and(|ac| ac.is_match(domain))
        || set.regexes.iter().any(|r| r.is_match(domain))
}
