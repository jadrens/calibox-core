//! Loads one object into the kernel.

use crate::btf::{Struct, Types};
use crate::object::{self, Embedded, Ops, Value};
use anyhow::{Context, Result, ensure};
use calibox_bpf::{
    Kernel, prepare,
    sys::{self, MapSpec},
};
use std::collections::HashMap;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::Path;

/// Objects to try on this kernel, best first.
pub fn candidates(kernel: &Kernel) -> Result<&'static [Embedded]> {
    let kernel = Types::parse(&kernel.raw)?;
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

/// Loads and registers the congestion controls of `object`.
pub fn load_cc(object: Embedded, kernel: &Kernel, shared: &Path) -> Result<Loaded> {
    let data = object.unpack()?;
    let ops = object::parse_ops(&data)?;
    ensure!(!ops.is_empty(), "no congestion control in the object");
    let types = Types::parse(&kernel.raw)?;
    let target = types.find_struct("tcp_congestion_ops")?;
    let wrapper = types.find_struct("bpf_struct_ops_tcp_congestion_ops")?;
    let mut prepared = prepare(object::parse_programs(&data)?, kernel, shared)?;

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
        let fd = prepared.load(program, sys::PROG_TYPE_STRUCT_OPS, index as u32, target.id)?;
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
    let object = object::parse_programs(&object::HOOK.unpack()?)?;
    prepare(object, kernel, shared)?.load(
        "cbcc_setsockopt",
        sys::PROG_TYPE_CGROUP_SOCKOPT,
        sys::ATTACH_CGROUP_SETSOCKOPT,
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{CC, CC_LEGACY, CC_V60, CC_V515, HOOK};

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
        let Ok(candidates) = candidates(&kernel) else {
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
