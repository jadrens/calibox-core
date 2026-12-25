//! The last load, on disk so that it is still known after a crash.

use anyhow::{Context, Result};
use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Written before the module gets into the kernel.
    Loading,
    Loaded,
    Crashed,
}

const STAGES: [(Stage, &str); 3] = [
    (Stage::Loading, "loading"),
    (Stage::Loaded, "loaded"),
    (Stage::Crashed, "crashed"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub boot: String,
    pub module: u64,
    pub stage: Stage,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    Load,
    /// Someone removed it from the running kernel.
    Unloaded,
    Crashed,
}

/// What to do when the module is not in the kernel. `crashed` tells how the last boot ended.
pub fn next(last: Option<Record>, now: &Record, crashed: impl FnOnce() -> bool) -> Next {
    // Another build of the module may have fixed the crash.
    let Some(last) = last.filter(|last| last.module == now.module) else {
        return Next::Load;
    };
    let same_boot = last.boot == now.boot;
    match last.stage {
        Stage::Crashed => Next::Crashed,
        // The process ended before the kernel took the module.
        Stage::Loading if same_boot => Next::Load,
        Stage::Loading => Next::Crashed,
        Stage::Loaded if same_boot => Next::Unloaded,
        Stage::Loaded if crashed() => Next::Crashed,
        Stage::Loaded => Next::Load,
    }
}

impl Record {
    /// A file that cannot be understood counts as none.
    pub fn read(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Self::parse(&text)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
        }
    }

    fn parse(text: &str) -> Option<Self> {
        let mut words = text.split_whitespace();
        let (boot, module, stage) = (words.next()?, words.next()?, words.next()?);
        Some(Self {
            boot: boot.to_owned(),
            module: u64::from_str_radix(module, 16).ok()?,
            stage: STAGES.iter().find(|(_, name)| *name == stage)?.0,
        })
    }

    /// Returns when the record is on disk.
    pub fn write(&self, path: &Path) -> Result<()> {
        let stage = STAGES.iter().find(|(stage, _)| *stage == self.stage);
        let line = format!("{} {:016x} {}\n", self.boot, self.module, stage.unwrap().1);
        let new = path.with_extension("new");
        (|| {
            let mut file = File::create(&new)?;
            file.write_all(line.as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&new, path)?;
            File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
        })()
        .with_context(|| format!("writing {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(boot: &str, module: u64, stage: Stage) -> Record {
        Record {
            boot: boot.to_owned(),
            module,
            stage,
        }
    }

    #[test]
    fn a_crash_stops_only_the_module_that_caused_it() {
        let now = record("b", 1, Stage::Loading);
        let next = |last, crashed: bool| next(last, &now, || crashed);
        assert_eq!(next(None, true), Next::Load);
        for (boot, stage, crashed, expected) in [
            ("a", Stage::Loading, false, Next::Crashed),
            ("a", Stage::Loaded, true, Next::Crashed),
            ("a", Stage::Loaded, false, Next::Load),
            ("a", Stage::Crashed, false, Next::Crashed),
            ("b", Stage::Loading, true, Next::Load),
            ("b", Stage::Loaded, true, Next::Unloaded),
            ("b", Stage::Crashed, false, Next::Crashed),
        ] {
            assert_eq!(next(Some(record(boot, 1, stage)), crashed), expected);
            assert_eq!(next(Some(record(boot, 2, stage)), crashed), Next::Load);
        }
    }

    #[test]
    fn records_survive_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kernel-module");
        assert_eq!(Record::read(&path).unwrap(), None);
        for (stage, _) in STAGES {
            let written = record("boot", 0xabc, stage);
            written.write(&path).unwrap();
            assert_eq!(Record::read(&path).unwrap(), Some(written));
        }
        std::fs::write(&path, "boot abc").unwrap();
        assert_eq!(Record::read(&path).unwrap(), None);
    }
}
