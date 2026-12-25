use std::cell::OnceCell;
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::Result;
use hashbrown::HashTable;
use regex::{Regex, RegexSet};
use smallvec::SmallVec;

use crate::DomainMatcher;

#[derive(Default)]
pub(crate) struct DomainSetBuilder {
    pub(crate) full: NameSetBuilder,
    pub(crate) suffix: NameSetBuilder,
    pub(crate) strict_suffix: NameSetBuilder,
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
pub(crate) struct Labels {
    names: SmallVec<[(u32, u64); 8]>,
    /// The [`secret_hash`] of each, once a set needs them.
    secret: OnceCell<SmallVec<[u64; 8]>>,
}

impl Labels {
    pub(crate) fn new(domain: &str) -> Self {
        let mut names = SmallVec::new();
        let mut hash = NameHash::NEW;
        for (index, byte) in domain.bytes().enumerate().rev() {
            if byte == b'.' {
                names.push((index as u32 + 1, hash.finish()));
            }
            hash.add(byte);
        }
        names.push((0, hash.finish()));
        Self {
            names,
            secret: OnceCell::new(),
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (usize, u64)> {
        self.names
            .iter()
            .map(|&(start, hash)| (start as usize, hash))
    }

    /// Like [`Self::iter`]. `domain` is the one of [`Self::new`].
    fn secret(&self, domain: &str) -> impl Iterator<Item = (usize, u64)> {
        let hashes = self.secret.get_or_init(|| {
            self.iter()
                .map(|(start, _)| secret_hash(&domain[start..]))
                .collect()
        });
        self.iter()
            .map(|(start, _)| start)
            .zip(hashes.iter().copied())
    }
}

pub(crate) enum NameSetBuilder {
    Names(HashSet<String>),
    Hashes(Vec<u64>),
}

impl Default for NameSetBuilder {
    fn default() -> Self {
        Self::Names(HashSet::new())
    }
}

impl NameSetBuilder {
    fn is_empty(&self) -> bool {
        match self {
            Self::Names(names) => names.is_empty(),
            Self::Hashes(hashes) => hashes.is_empty(),
        }
    }

    pub(crate) fn insert(&mut self, name: String) {
        match self {
            Self::Names(names) => {
                names.insert(name);
            }
            Self::Hashes(hashes) => hashes.push(secret_hash(&name)),
        }
    }
}

/// Unlike [`hash_name`], nobody can find another name with the same hash, because the key is
/// random. So it can stand for the name: in a set of 100,000 names, one lookup in 10^14 is wrong.
fn secret_hash(name: &str) -> u64 {
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    KEY.hash_one(name)
}

struct NameTable(HashTable<Box<str>>);

impl NameTable {
    fn new(names: HashSet<String>) -> Self {
        let mut table = HashTable::with_capacity(names.len());
        for name in names {
            table.insert_unique(hash_name(&name), name.into_boxed_str(), |name| {
                hash_name(name)
            });
        }
        Self(table)
    }

    fn contains(&self, name: &str, hash: u64) -> bool {
        !self.0.is_empty() && self.0.find(hash, |entry| **entry == *name).is_some()
    }
}

/// Sorted hashes. Takes 8 bytes for each name.
struct HashList(Box<[u64]>);

impl HashList {
    fn new(mut hashes: Vec<u64>) -> Self {
        hashes.sort_unstable();
        hashes.dedup();
        Self(hashes.into())
    }

    fn contains(&self, hash: u64) -> bool {
        self.0.binary_search(&hash).is_ok()
    }
}

/// The names of a set, by how they match.
struct Names<T> {
    full: T,
    suffix: T,
    strict_suffix: T,
}

enum NameSets {
    Names(Names<NameTable>),
    Hashes(Names<HashList>),
}

impl NameSets {
    fn new(full: NameSetBuilder, suffix: NameSetBuilder, strict_suffix: NameSetBuilder) -> Self {
        use NameSetBuilder::{Hashes, Names as Strings};
        match (full, suffix, strict_suffix) {
            (Strings(full), Strings(suffix), Strings(strict_suffix)) => Self::Names(Names {
                full: NameTable::new(full),
                suffix: NameTable::new(suffix),
                strict_suffix: NameTable::new(strict_suffix),
            }),
            (Hashes(full), Hashes(suffix), Hashes(strict_suffix)) => Self::Hashes(Names {
                full: HashList::new(full),
                suffix: HashList::new(suffix),
                strict_suffix: HashList::new(strict_suffix),
            }),
            _ => unreachable!("DomainSetBuilder::new makes them the same"),
        }
    }
}

impl DomainSetBuilder {
    /// With `low_mem`, the set does not keep the names.
    pub(crate) fn new(low_mem: bool) -> Self {
        let names = || {
            if low_mem {
                NameSetBuilder::Hashes(Vec::new())
            } else {
                NameSetBuilder::default()
            }
        };
        Self {
            full: names(),
            suffix: names(),
            strict_suffix: names(),
            ..Default::default()
        }
    }

    pub(crate) fn build(self, mode: DomainMatcher) -> Result<DomainSet> {
        let empty = self.full.is_empty()
            && self.suffix.is_empty()
            && self.strict_suffix.is_empty()
            && self.keywords.is_empty()
            && self.regex_patterns.is_empty();
        let names = NameSets::new(self.full, self.suffix, self.strict_suffix);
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
                    empty,
                    names,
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
                    empty,
                    names,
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
    empty: bool,
    names: NameSets,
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

    pub(crate) fn is_empty(&self) -> bool {
        self.empty
    }

    /// `labels` are those of `domain`.
    #[inline]
    pub(crate) fn matches(&self, domain: &str, labels: &Labels) -> bool {
        (self.domain_lookup)(self, domain, labels)
    }

    #[inline]
    fn matches_exact_or_suffix(&self, domain: &str, labels: &Labels) -> bool {
        match &self.names {
            NameSets::Names(names) => labels.iter().any(|(start, hash)| {
                let name = &domain[start..];
                let other = if start == 0 {
                    &names.full
                } else {
                    &names.strict_suffix
                };
                names.suffix.contains(name, hash) || other.contains(name, hash)
            }),
            NameSets::Hashes(names) => labels.secret(domain).any(|(start, hash)| {
                let other = if start == 0 {
                    &names.full
                } else {
                    &names.strict_suffix
                };
                names.suffix.contains(hash) || other.contains(hash)
            }),
        }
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
