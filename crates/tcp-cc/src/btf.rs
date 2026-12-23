//! Reads the few type details that `aya-obj` keeps private: struct members and function prototypes.

use anyhow::{Context, Result, bail, ensure};

const INT: u32 = 1;
const PTR: u32 = 2;
const ARRAY: u32 = 3;
const STRUCT: u32 = 4;
const ENUM: u32 = 6;
const FUNC_PROTO: u32 = 13;
const FLOAT: u32 = 16;

pub struct Types<'a> {
    strings: &'a [u8],
    /// Each type from its header on. Type 0 is `void` and is not stored.
    types: Vec<&'a [u8]>,
}

pub struct Struct {
    pub id: u32,
    pub size: usize,
    pub members: Vec<Member>,
}

pub struct Member {
    pub name: String,
    pub type_id: u32,
    /// In bytes.
    pub offset: usize,
}

impl Struct {
    pub fn member(&self, name: &str) -> Option<(usize, &Member)> {
        self.members
            .iter()
            .enumerate()
            .find(|(_, m)| m.name == name)
    }
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32> {
    let bytes = data.get(offset..offset + 4).context("truncated BTF")?;
    Ok(u32::from_ne_bytes(bytes.try_into()?))
}

impl<'a> Types<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(
            data.get(..2) == Some(&0xeb9f_u16.to_ne_bytes()),
            "not BTF data"
        );
        let header = u32_at(data, 4)? as usize;
        let part = |at: usize| -> Result<&'a [u8]> {
            let start = header + u32_at(data, at)? as usize;
            let len = u32_at(data, at + 4)? as usize;
            data.get(start..start + len).context("truncated BTF")
        };
        let (mut rest, strings) = (part(8)?, part(16)?);
        let mut types = Vec::new();
        while !rest.is_empty() {
            let info = u32_at(rest, 4)?;
            let count = (info & 0xffff) as usize;
            let extra = match info >> 24 & 0x1f {
                INT | 14 | 17 => 4,
                ARRAY => 12,
                STRUCT | 5 | 15 | 19 => 12 * count,
                ENUM | FUNC_PROTO => 8 * count,
                PTR | 7..=12 | FLOAT | 18 => 0,
                kind => bail!("unknown BTF kind {kind}"),
            };
            types.push(rest);
            rest = rest.get(12 + extra..).context("truncated BTF")?;
        }
        Ok(Self { strings, types })
    }

    fn get(&self, id: u32) -> Result<(u32, &'a [u8])> {
        let data = *(id as usize)
            .checked_sub(1)
            .and_then(|i| self.types.get(i))
            .with_context(|| format!("no BTF type {id}"))?;
        Ok((u32_at(data, 4)? >> 24 & 0x1f, data))
    }

    fn string(&self, offset: u32) -> &'a str {
        let rest = self.strings.get(offset as usize..).unwrap_or_default();
        let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        std::str::from_utf8(&rest[..end]).unwrap_or_default()
    }

    pub fn find_struct(&self, name: &str) -> Result<Struct> {
        for (i, data) in self.types.iter().enumerate() {
            let info = u32_at(data, 4)?;
            if info >> 24 & 0x1f != STRUCT || self.string(u32_at(data, 0)?) != name {
                continue;
            }
            let members = (0..(info & 0xffff) as usize)
                .map(|m| {
                    let at = 12 + 12 * m;
                    // With the kind flag set, the upper 8 bits hold the size of a bit field.
                    let bits = u32_at(data, at + 8)?;
                    let bits = if info >> 31 == 1 {
                        bits & 0xff_ffff
                    } else {
                        bits
                    };
                    Ok(Member {
                        name: self.string(u32_at(data, at)?).to_owned(),
                        type_id: u32_at(data, at + 4)?,
                        offset: bits as usize / 8,
                    })
                })
                .collect::<Result<_>>()?;
            return Ok(Struct {
                id: i as u32 + 1,
                size: u32_at(data, 8)? as usize,
                members,
            });
        }
        bail!("no struct {name} in BTF")
    }

    /// Follows typedefs and qualifiers.
    fn resolve(&self, mut id: u32) -> Result<(u32, &'a [u8])> {
        for _ in 0..32 {
            let (kind, data) = self.get(id)?;
            if !matches!(kind, 8..=11 | 18) {
                return Ok((kind, data));
            }
            id = u32_at(data, 8)?;
        }
        bail!("BTF type {id} is nested too deeply")
    }

    pub fn size_of(&self, id: u32) -> Result<usize> {
        let (kind, data) = self.resolve(id)?;
        Ok(match kind {
            PTR => 8,
            ARRAY => self.size_of(u32_at(data, 12)?)? * u32_at(data, 20)? as usize,
            INT | STRUCT | 5 | ENUM | FLOAT | 19 => u32_at(data, 8)? as usize,
            _ => bail!("BTF kind {kind} has no size"),
        })
    }

    /// Number of parameters if the type is a function pointer.
    pub fn function_pointer_params(&self, id: u32) -> Result<Option<usize>> {
        let (PTR, data) = self.resolve(id)? else {
            return Ok(None);
        };
        let target = u32_at(data, 8)?;
        if target == 0 {
            return Ok(None);
        }
        let (kind, proto) = self.resolve(target)?;
        Ok(match kind {
            FUNC_PROTO => Some((u32_at(proto, 4)? & 0xffff) as usize),
            _ => None,
        })
    }
}
