//! The embedded objects and what `aya-obj` does not read from them: the struct_ops definitions.

use crate::btf::Types;
use anyhow::{Context, Result, bail};
use object::{Object as _, ObjectSection as _, ObjectSymbol as _, RelocationTarget};
use std::collections::HashMap;
use std::io::Read as _;

macro_rules! embedded {
    ($name:literal) => {
        Embedded {
            name: $name,
            data: include_bytes!(concat!("../bpf/", $name, ".bpf.o.gz")),
        }
    };
}

/// One object per kernel interface, see `tools/tcp-cc/README.md`.
pub const CC: Embedded = embedded!("cc");
pub const CC_LEGACY: Embedded = embedded!("cc-legacy");
pub const CC_V60: Embedded = embedded!("cc-v60");
pub const CC_V515: Embedded = embedded!("cc-v515");
pub const HOOK: Embedded = embedded!("hook");

#[derive(Clone, Copy)]
pub struct Embedded {
    pub name: &'static str,
    data: &'static [u8],
}

impl Embedded {
    pub fn unpack(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(self.data)
            .read_to_end(&mut out)
            .with_context(|| format!("unpacking {}.bpf.o", self.name))?;
        Ok(out)
    }
}

/// Identifies this build of the objects (FNV-1a).
pub fn version() -> u64 {
    [CC, CC_LEGACY, CC_V60, CC_V515, HOOK]
        .iter()
        .flat_map(|o| o.data)
        .fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
        })
}

/// `aya-obj` rejects `struct_ops` sections, but treats all program types alike. Gives the section
/// another supported name of the same length, in the ELF and the BTF string tables.
pub fn parse_programs(data: &[u8]) -> Result<aya_obj::Object> {
    const FROM: &[u8] = b"struct_ops\0";
    const TO: &[u8] = b"perf_event\0";
    let mut data = data.to_vec();
    let mut at = 0;
    while let Some(found) = data[at..].windows(FROM.len()).position(|w| w == FROM) {
        at += found;
        data[at..at + TO.len()].copy_from_slice(TO);
    }
    Ok(aya_obj::Object::parse(&data)?)
}

/// A `struct tcp_congestion_ops` defined in the object.
#[derive(Debug)]
pub struct Ops {
    pub name: String,
    /// Registered through a bpf_link.
    pub link: bool,
    pub members: Vec<(String, Value)>,
}

#[derive(Debug, PartialEq)]
pub enum Value {
    Program(String),
    /// Data that is not all zero.
    Data(Vec<u8>),
}

pub fn parse_ops(data: &[u8]) -> Result<Vec<Ops>> {
    let elf = object::read::elf::ElfFile64::<object::Endianness>::parse(data)?;
    let btf = elf.section_by_name(".BTF").context("no .BTF section")?;
    let types = Types::parse(btf.data()?)?;
    let layout = types.find_struct("tcp_congestion_ops___cbcc")?;
    let mut out = Vec::new();
    for (section, link) in [(".struct_ops", false), (".struct_ops.link", true)] {
        let Some(section) = elf.section_by_name(section) else {
            continue;
        };
        let content = section.data()?;
        let mut programs = HashMap::new();
        for (offset, relocation) in section.relocations() {
            let RelocationTarget::Symbol(symbol) = relocation.target() else {
                bail!("unexpected relocation in struct_ops");
            };
            programs.insert(
                offset as usize,
                elf.symbol_by_index(symbol)?.name()?.to_owned(),
            );
        }
        for symbol in elf.symbols() {
            if symbol.section_index() != Some(section.index())
                || symbol.kind() != object::SymbolKind::Data
            {
                continue;
            }
            let base = symbol.address() as usize;
            let mut members = Vec::new();
            for member in &layout.members {
                let start = base + member.offset;
                let bytes = content
                    .get(start..start + types.size_of(member.type_id)?)
                    .context("struct_ops data is too short")?;
                if let Some(program) = programs.get(&start) {
                    members.push((member.name.clone(), Value::Program(program.clone())));
                } else if bytes.iter().any(|b| *b != 0) {
                    members.push((member.name.clone(), Value::Data(bytes.to_vec())));
                }
            }
            out.push(Ops {
                name: symbol.name()?.to_owned(),
                link,
                members,
            });
        }
    }
    Ok(out)
}
