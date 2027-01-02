//! The apps of `geoapp.dat`. It has the same format as `geosite.dat`, with other kinds of entries.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use regex::{RegexSet, RegexSetBuilder};

use crate::Owner;

#[derive(Default)]
pub(crate) struct AppSetBuilder {
    set: AppSet,
    patterns: Vec<String>,
}

/// The programs of a group.
#[derive(Default)]
pub(crate) struct AppSet {
    /// In lower case and without `.exe`. Apps of macOS end with `.app`.
    names: HashSet<Box<str>>,
    /// Android packages.
    packages: HashSet<Box<str>>,
    patterns: RegexSet,
}

impl AppSetBuilder {
    pub(crate) fn add(&mut self, kind: i32, value: String) -> Result<()> {
        ensure!(!value.is_empty(), "empty GEOAPP entry");
        match kind {
            0 => _ = self.set.names.insert(program_name(&value).into()),
            1 => self.patterns.push(value),
            2 => _ = self.set.packages.insert(value.into()),
            _ => bail!("unknown GEOAPP entry type {kind}"),
        }
        Ok(())
    }

    pub(crate) fn build(self) -> Result<AppSet> {
        let patterns = RegexSetBuilder::new(self.patterns)
            .case_insensitive(true)
            .build()?;
        Ok(AppSet {
            patterns,
            ..self.set
        })
    }
}

/// The same on all systems.
fn program_name(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_owned()
}

impl AppSet {
    pub(crate) fn has(&self, owner: &Owner) -> bool {
        let name = owner.name.as_deref();
        name.is_some_and(|name| {
            // Android calls the other processes of an app `<package>:<name>`.
            let package = name.split(':').next().unwrap_or(name);
            self.names.contains(program_name(name).as_str())
                || self.packages.contains(package)
                || self.patterns.is_match(name)
        }) || owner.path.as_deref().is_some_and(|path| self.has_app(path))
    }

    /// On macOS, the programs of an app are in the folder `<name>.app`, whatever they are called.
    fn has_app(&self, path: &Path) -> bool {
        path.iter()
            .filter_map(|folder| folder.to_str())
            .map(str::to_ascii_lowercase)
            .any(|folder| folder.ends_with(".app") && self.names.contains(folder.as_str()))
    }
}
