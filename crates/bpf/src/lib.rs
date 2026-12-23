//! Loads eBPF objects without libbpf. `aya-obj` reads the ELF file and applies CO-RE, and [`sys`] holds
//! the system calls.
#![cfg(target_os = "linux")]

pub mod sys;

use anyhow::{Context, Result};
pub use aya_obj::Object;
use aya_obj::btf::{Btf, BtfFeatures};
use aya_obj::maps::{Map, PinningType};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::Path;
use sys::{MapSpec, ProgramSpec};

/// Unpacks an embedded object.
pub fn unpack(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data).read_to_end(&mut out)?;
    Ok(out)
}

/// The running kernel: its types and version.
pub struct Kernel {
    /// The BTF data of the kernel.
    pub raw: Vec<u8>,
    pub btf: Btf,
    features: BtfFeatures,
}

impl Kernel {
    pub fn read() -> Result<Self> {
        let path = "/sys/kernel/btf/vmlinux";
        let raw = std::fs::read(path).with_context(|| {
            format!("cannot read {path}, the kernel needs CONFIG_DEBUG_INFO_BTF")
        })?;
        let btf = Btf::parse(&raw, Default::default())?;
        let version = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
        Ok(Self {
            raw,
            btf,
            features: btf_features(parse_version(&version)),
        })
    }
}

fn parse_version(release: &str) -> (u32, u32) {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

/// Unsupported kinds are replaced before the types are loaded. A backport only means that a
/// supported one is replaced too.
fn btf_features(version: (u32, u32)) -> BtfFeatures {
    BtfFeatures::new(
        true,
        true,
        true,
        false,
        true,
        version >= (5, 16),
        version >= (5, 17),
        version >= (6, 0),
    )
}

/// Programs that only have to be loaded.
pub struct Prepared {
    pub object: Object,
    pub btf: OwnedFd,
    pub maps: HashMap<String, OwnedFd>,
}

/// Creates the maps and fits the programs to this kernel. `shared` is where maps pinned by name live.
pub fn prepare(mut object: Object, kernel: &Kernel, shared: &Path) -> Result<Prepared> {
    object.relocate_btf(&kernel.btf)?;
    let types = object
        .fixup_and_sanitize_btf(&kernel.features)?
        .context("the object has no BTF")?
        .to_bytes();
    let btf = sys::load_btf(&types).context("loading BTF")?;
    let definitions = object.maps.clone();
    let mut maps = HashMap::new();
    for (name, map) in &definitions {
        let fd = create_map(name, map, &btf, shared).with_context(|| format!("map {name}"))?;
        maps.insert(name.clone(), fd);
    }
    let sections: HashSet<usize> = object
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    object.relocate_maps(
        definitions
            .iter()
            .map(|(name, map)| (name.as_str(), maps[name].as_raw_fd(), map)),
        &sections,
    )?;
    object.relocate_calls(&sections)?;
    Ok(Prepared { object, btf, maps })
}

fn create_map(name: &str, map: &Map, btf: &OwnedFd, shared: &Path) -> Result<OwnedFd> {
    let (key_type, value_type) = match map {
        Map::Btf(m) => (m.def.btf_key_type_id, m.def.btf_value_type_id),
        Map::Legacy(_) => (0, 0),
    };
    let spec = MapSpec {
        name,
        kind: map.map_type(),
        key_size: map.key_size(),
        value_size: map.value_size(),
        max_entries: map.max_entries(),
        flags: map.map_flags(),
        key_type,
        value_type,
        kernel_value_type: 0,
    };
    let btf = (key_type != 0).then_some(btf);
    if map.pinning() == PinningType::ByName {
        let pin = shared.join(name);
        if let Ok(existing) = sys::open_pin(&pin) {
            if sys::map_matches(&existing, &spec)? {
                return Ok(existing);
            }
            // Another version with another layout. Its programs keep their own reference.
            std::fs::remove_file(&pin)?;
        }
        let fd = sys::create_map(&spec, btf)?;
        sys::pin(&fd, &pin)?;
        return Ok(fd);
    }
    let fd = sys::create_map(&spec, btf)?;
    if !map.data().is_empty() {
        sys::set_map_value(&fd, map.data())?;
        if name.starts_with(".rodata") {
            sys::freeze_map(&fd)?;
        }
    }
    Ok(fd)
}

impl Prepared {
    pub fn load(
        &self,
        program: &str,
        kind: u32,
        attach_type: u32,
        type_id: u32,
    ) -> Result<OwnedFd> {
        let entry = self
            .object
            .programs
            .get(program)
            .with_context(|| format!("no program {program}"))?;
        sys::load_program(
            &ProgramSpec {
                function: &self.object.functions[&entry.function_key()],
                license: &entry.license,
                kind,
                attach_type,
                attach_type_id: type_id,
            },
            &self.btf,
        )
        .with_context(|| format!("loading {program}"))
    }
}

/// The root of the cgroup v2 tree, also when v1 is mounted beside it.
pub fn cgroup_root() -> Result<File> {
    let mounts = std::fs::read_to_string("/proc/self/mounts")?;
    let path = mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ').skip(1);
            Some((fields.next()?, fields.next()?))
        })
        .find_map(|(path, kind)| (kind == "cgroup2").then_some(path))
        .context("no cgroup v2 mount")?;
    File::open(path).with_context(|| format!("opening {path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("7.3.6-3-cachyos\n"), (7, 3));
        assert_eq!(parse_version("5.15.0-051500-generic"), (5, 15));
        assert_eq!(parse_version(""), (0, 0));
    }
}
