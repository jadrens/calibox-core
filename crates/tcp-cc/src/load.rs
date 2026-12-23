//! Loads one object into the kernel.

use crate::btf::{Struct, Types};
use crate::object::{self, Embedded, Ops, Value};
use crate::sys::{self, MapSpec, ProgramSpec};
use anyhow::{Context, Result, ensure};
use aya_obj::btf::{Btf, BtfFeatures};
use aya_obj::maps::{Map, PinningType};
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::Path;

/// The running kernel: its types and version.
pub struct Kernel {
    raw: Vec<u8>,
    btf: Btf,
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

    /// Objects to try on this kernel, best first.
    pub fn candidates(&self) -> Result<&'static [Embedded]> {
        candidates(&Types::parse(&self.raw)?)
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

pub fn candidates(kernel: &Types<'_>) -> Result<&'static [Embedded]> {
    let ops = kernel
        .find_struct("tcp_congestion_ops")
        .context("the kernel has no TCP congestion control types")?;
    if ops.member("cwnd_event_tx_start").is_some() {
        return Ok(&[object::CC]);
    }
    let params = match ops.member("cong_control") {
        Some((_, member)) => kernel.function_pointer_params(member.type_id)?,
        None => None,
    };
    match params {
        Some(4) => Ok(&[object::CC_LEGACY]),
        // The types do not tell whether sk_pacing_rate is writable (6.0, or a backport).
        Some(2) => Ok(&[object::CC_V60, object::CC_V515]),
        _ => anyhow::bail!("this kernel's tcp_congestion_ops is not supported"),
    }
}

/// Everything loaded from the congestion control object. Registered, but not yet pinned.
pub struct Loaded {
    pub ops: Vec<Registered>,
    /// The profile table that `ctl.py` tunes.
    pub profiles: Option<OwnedFd>,
}

pub struct Registered {
    pub name: String,
    pub map: OwnedFd,
    pub link: Option<OwnedFd>,
}

impl Registered {
    pub fn unregister(&self) {
        // Dropping a link unregisters it.
        if self.link.is_none() {
            let _ = sys::clear_map_value(&self.map);
        }
    }
}

struct Prepared {
    object: aya_obj::Object,
    btf: OwnedFd,
    maps: HashMap<String, OwnedFd>,
}

/// Creates the maps and fits the programs to this kernel. `shared` is where maps pinned by name live.
fn prepare(data: &[u8], kernel: &Kernel, shared: &Path) -> Result<Prepared> {
    let mut object = object::parse_programs(data)?;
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

/// Loads and registers the congestion controls of `object`.
pub fn load_cc(object: Embedded, kernel: &Kernel, shared: &Path) -> Result<Loaded> {
    let data = object.unpack()?;
    let ops = object::parse_ops(&data)?;
    ensure!(!ops.is_empty(), "no congestion control in the object");
    let types = Types::parse(&kernel.raw)?;
    let target = types.find_struct("tcp_congestion_ops")?;
    let wrapper = types.find_struct("bpf_struct_ops_tcp_congestion_ops")?;
    let mut prepared = prepare(&data, kernel, shared)?;

    let mut programs = HashMap::new();
    for (member, program) in ops
        .iter()
        .flat_map(|o| &o.members)
        .filter_map(|(m, v)| match v {
            Value::Program(p) => Some((m, p)),
            Value::Data(_) => None,
        })
    {
        if programs.contains_key(program) {
            continue;
        }
        let (index, _) = target
            .member(member)
            .with_context(|| format!("the kernel has no tcp_congestion_ops.{member}"))?;
        let entry = prepared
            .object
            .programs
            .get(program)
            .with_context(|| format!("no program {program}"))?;
        let spec = ProgramSpec {
            function: &prepared.object.functions[&entry.function_key()],
            license: &entry.license,
            kind: sys::PROG_TYPE_STRUCT_OPS,
            attach_type: index as u32,
            attach_type_id: target.id,
        };
        let fd = sys::load_program(&spec, &prepared.btf)
            .with_context(|| format!("loading {program}"))?;
        programs.insert(program.clone(), fd);
    }

    let mut loaded = Loaded {
        ops: Vec::new(),
        profiles: prepared.maps.remove(".data"),
    };
    for definition in &ops {
        let result = kernel_value(definition, &types, &target, &wrapper, &programs)
            .and_then(|value| register(definition, &value, wrapper.id, &prepared.btf));
        match result.with_context(|| format!("registering {}", definition.name)) {
            Ok(registered) => loaded.ops.push(registered),
            Err(error) => {
                loaded.ops.iter().for_each(Registered::unregister);
                return Err(error);
            }
        }
    }
    Ok(loaded)
}

/// Lays the definition out as the kernel's `bpf_struct_ops_tcp_congestion_ops`.
fn kernel_value(
    ops: &Ops,
    types: &Types<'_>,
    target: &Struct,
    wrapper: &Struct,
    programs: &HashMap<String, OwnedFd>,
) -> Result<Vec<u8>> {
    let (_, data) = wrapper
        .member("data")
        .context("unknown struct_ops layout")?;
    let mut out = vec![0; wrapper.size];
    for (name, value) in &ops.members {
        let (_, member) = target
            .member(name)
            .with_context(|| format!("the kernel has no tcp_congestion_ops.{name}"))?;
        let program;
        let bytes = match value {
            Value::Program(name) => {
                program = (programs[name].as_raw_fd() as u64).to_ne_bytes();
                &program[..]
            }
            Value::Data(bytes) => bytes,
        };
        ensure!(
            types.size_of(member.type_id)? == bytes.len(),
            "tcp_congestion_ops.{name} has another size in this kernel"
        );
        let start = data.offset + member.offset;
        out.get_mut(start..start + bytes.len())
            .context("unknown struct_ops layout")?
            .copy_from_slice(bytes);
    }
    Ok(out)
}

fn register(ops: &Ops, value: &[u8], value_type: u32, btf: &OwnedFd) -> Result<Registered> {
    let map = sys::create_map(
        &MapSpec {
            name: &ops.name,
            kind: sys::MAP_TYPE_STRUCT_OPS,
            key_size: 4,
            value_size: value.len() as u32,
            max_entries: 1,
            flags: if ops.link { sys::MAP_FLAG_LINK } else { 0 },
            kernel_value_type: value_type,
            ..Default::default()
        },
        Some(btf),
    )?;
    // The name of a version that is being replaced stays taken until the kernel has cleaned it up.
    retry_while_taken(|| sys::set_map_value(&map, value))?;
    let link = if ops.link {
        Some(retry_while_taken(|| sys::link_struct_ops(&map))?)
    } else {
        None
    };
    Ok(Registered {
        name: ops.name.clone(),
        map,
        link,
    })
}

fn retry_while_taken<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..40 {
        match f() {
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            result => return result,
        }
    }
    f()
}

/// Loads the setsockopt hook. It is not attached yet.
pub fn load_hook(kernel: &Kernel, shared: &Path) -> Result<OwnedFd> {
    let prepared = prepare(&object::HOOK.unpack()?, kernel, shared)?;
    let program = prepared
        .object
        .programs
        .get("cbcc_setsockopt")
        .context("no hook program")?;
    sys::load_program(
        &ProgramSpec {
            function: &prepared.object.functions[&program.function_key()],
            license: &program.license,
            kind: sys::PROG_TYPE_CGROUP_SOCKOPT,
            attach_type: sys::ATTACH_CGROUP_SETSOCKOPT,
            attach_type_id: 0,
        },
        &prepared.btf,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{CC, CC_LEGACY, CC_V60, CC_V515, HOOK};

    #[test]
    fn versions() {
        assert_eq!(parse_version("7.3.6-3-cachyos\n"), (7, 3));
        assert_eq!(parse_version("5.15.0-051500-generic"), (5, 15));
        assert_eq!(parse_version(""), (0, 0));
    }

    #[test]
    fn embedded_objects_define_every_congestion_control() {
        for object in [CC, CC_LEGACY, CC_V60, CC_V515] {
            let data = object.unpack().unwrap();
            let programs = object::parse_programs(&data).unwrap().programs;
            let mut names = Vec::new();
            for ops in object::parse_ops(&data).unwrap() {
                assert_eq!(ops.link, matches!(object.name, "cc" | "cc-legacy"));
                for (member, value) in &ops.members {
                    match value {
                        Value::Program(p) => assert!(programs.contains_key(p), "{p}"),
                        Value::Data(d) if member == "name" => {
                            let text = String::from_utf8(d.clone()).unwrap();
                            names.push(text.trim_end_matches('\0').to_owned());
                        }
                        Value::Data(_) => assert_eq!(member, "flags"),
                    }
                }
            }
            names.sort();
            assert_eq!(
                names,
                [
                    "cb_bbr",
                    "cb_bbr_aggr",
                    "cb_bbr_cons",
                    "cb_bbr_insane",
                    "cb_brutal"
                ]
            );
        }
        let hook = aya_obj::Object::parse(&HOOK.unpack().unwrap()).unwrap();
        assert!(hook.programs.contains_key("cbcc_setsockopt"));
    }

    /// Checks everything that needs no privileges against the running kernel.
    #[test]
    fn programs_fit_this_kernel() {
        let Ok(kernel) = Kernel::read() else { return };
        let Ok(candidates) = kernel.candidates() else {
            return;
        };
        let types = Types::parse(&kernel.raw).unwrap();
        let target = types.find_struct("tcp_congestion_ops").unwrap();
        let wrapper = types
            .find_struct("bpf_struct_ops_tcp_congestion_ops")
            .unwrap();
        for object in candidates {
            let data = object.unpack().unwrap();
            let mut programs = object::parse_programs(&data).unwrap();
            programs.relocate_btf(&kernel.btf).unwrap();
            for ops in object::parse_ops(&data).unwrap() {
                let fds = programs
                    .programs
                    .keys()
                    .map(|name| {
                        (
                            name.clone(),
                            std::fs::File::open("/dev/null").unwrap().into(),
                        )
                    })
                    .collect();
                kernel_value(&ops, &types, &target, &wrapper, &fds).unwrap();
            }
        }
    }
}
