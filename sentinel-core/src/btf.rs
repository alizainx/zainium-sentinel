// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 Zainium Dynamics

//! Read struct field offsets from the kernel's BTF (/sys/kernel/btf/vmlinux).
//!
//! Rust eBPF has no CO-RE, so the probe cannot be compiled against one
//! kernel's struct layout: `file->f_mode`, for one, moved between 6.x
//! releases. Instead zsentinel looks the offsets up here, on the running
//! kernel, and hands them to the probe as constants before it is loaded.
//!
//! Format: include/uapi/linux/btf.h and Documentation/bpf/btf.rst.

use std::collections::HashMap;

use anyhow::{Context, Result, bail};

pub const VMLINUX: &str = "/sys/kernel/btf/vmlinux";

const MAGIC: u16 = 0xeb9f;

const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

struct Member {
    name: u32,
    ty: u32,
    bit_offset: u32,
}

struct Type {
    kind: u32,
    name: u32,
    /// size, or the referenced type for typedef/const/volatile/...
    size_or_type: u32,
    members: Vec<Member>,
}

pub struct Btf {
    /// Index = type id; id 0 is `void`.
    types: Vec<Type>,
    strings: Vec<u8>,
    structs: HashMap<String, u32>,
}

fn u16_at(d: &[u8], at: usize) -> Result<u16> {
    let b = d.get(at..at + 2).context("BTF is truncated")?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], at: usize) -> Result<u32> {
    let b = d.get(at..at + 4).context("BTF is truncated")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

impl Btf {
    pub fn from_sys_fs() -> Result<Self> {
        let data = std::fs::read(VMLINUX).with_context(|| {
            format!("cannot read {VMLINUX}; the kernel needs CONFIG_DEBUG_INFO_BTF=y")
        })?;
        Self::parse(&data)
    }

    pub fn parse(d: &[u8]) -> Result<Self> {
        if u16_at(d, 0)? != MAGIC {
            bail!("not little-endian BTF");
        }
        let hdr_len = u32_at(d, 4)? as usize;
        let type_off = u32_at(d, 8)? as usize;
        let type_len = u32_at(d, 12)? as usize;
        let str_off = u32_at(d, 16)? as usize;
        let str_len = u32_at(d, 20)? as usize;
        let strings = d
            .get(hdr_len + str_off..hdr_len + str_off + str_len)
            .context("BTF string section is out of range")?
            .to_vec();

        let mut types = vec![Type {
            kind: 0,
            name: 0,
            size_or_type: 0,
            members: Vec::new(),
        }];
        let mut at = hdr_len + type_off;
        let end = at + type_len;
        while at < end {
            let name = u32_at(d, at)?;
            let info = u32_at(d, at + 4)?;
            let size_or_type = u32_at(d, at + 8)?;
            at += 12;
            let vlen = (info & 0xffff) as usize;
            let kind = (info >> 24) & 0x1f;
            let bitfields = info >> 31 == 1;
            let mut members = Vec::new();
            match kind {
                KIND_STRUCT | KIND_UNION => {
                    for i in 0..vlen {
                        let m = at + 12 * i;
                        let off = u32_at(d, m + 8)?;
                        members.push(Member {
                            name: u32_at(d, m)?,
                            ty: u32_at(d, m + 4)?,
                            // With the kind flag set, the top 8 bits hold a
                            // bitfield size and the rest the bit offset.
                            bit_offset: if bitfields { off & 0x00ff_ffff } else { off },
                        });
                    }
                    at += 12 * vlen;
                }
                KIND_ENUM | KIND_FUNC_PROTO => at += 8 * vlen,
                KIND_DATASEC | KIND_ENUM64 => at += 12 * vlen,
                KIND_INT | KIND_VAR | KIND_DECL_TAG => at += 4,
                KIND_ARRAY => at += 12,
                _ => {}
            }
            types.push(Type {
                kind,
                name,
                size_or_type,
                members,
            });
        }

        let mut btf = Btf {
            types,
            strings,
            structs: HashMap::new(),
        };
        for id in 1..btf.types.len() {
            let t = &btf.types[id];
            if t.kind == KIND_STRUCT && t.name != 0 {
                let name = btf.name(t.name).to_string();
                btf.structs.entry(name).or_insert(id as u32);
            }
        }
        Ok(btf)
    }

    fn name(&self, off: u32) -> &str {
        let rest = self.strings.get(off as usize..).unwrap_or_default();
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        std::str::from_utf8(&rest[..end]).unwrap_or("")
    }

    /// Skip typedef, const, volatile, restrict and type tags.
    fn resolve(&self, mut id: u32) -> Option<&Type> {
        loop {
            let t = self.types.get(id as usize)?;
            match t.kind {
                KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT | KIND_TYPE_TAG => {
                    id = t.size_or_type
                }
                _ => return Some(t),
            }
        }
    }

    fn find(&self, t: &Type, field: &str, base_bits: u32) -> Option<u32> {
        for m in &t.members {
            if m.name != 0 {
                if self.name(m.name) == field {
                    return Some(base_bits + m.bit_offset);
                }
                continue;
            }
            // Anonymous struct or union: its fields count as the parent's.
            if let Some(inner) = self.resolve(m.ty)
                && matches!(inner.kind, KIND_STRUCT | KIND_UNION)
                && let Some(off) = self.find(inner, field, base_bits + m.bit_offset)
            {
                return Some(off);
            }
        }
        None
    }

    /// Byte offset of `field` inside `struct name`.
    pub fn member_offset(&self, name: &str, field: &str) -> Result<u32> {
        let id = *self
            .structs
            .get(name)
            .with_context(|| format!("struct {name} is not in the kernel's BTF"))?;
        let bits = self
            .find(&self.types[id as usize], field, 0)
            .with_context(|| format!("struct {name} has no field {field}"))?;
        if bits % 8 != 0 {
            bail!("{name}.{field} is a bitfield");
        }
        Ok(bits / 8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hand-built BTF blob: struct s { int a; union { int b; long c; }; }.
    fn sample() -> Vec<u8> {
        let strings = b"\0int\0long\0s\0a\0b\0c\0".to_vec();
        let mut ty = Vec::new();
        let mut push = |words: &[u32]| {
            for w in words {
                ty.extend_from_slice(&w.to_le_bytes());
            }
        };
        // 1: int (4 bytes)
        push(&[1, KIND_INT << 24, 4, 32]);
        // 2: long (8 bytes)
        push(&[5, KIND_INT << 24, 8, 64]);
        // 3: anonymous union { int b; long c; }
        push(&[0, (KIND_UNION << 24) | 2, 8, 14, 1, 0, 16, 2, 0]);
        // 4: struct s { int a; <union 3> at bit 64; }
        push(&[10, (KIND_STRUCT << 24) | 2, 16, 12, 1, 0, 0, 3, 64]);

        let mut d = Vec::new();
        d.extend_from_slice(&MAGIC.to_le_bytes());
        d.extend_from_slice(&[1, 0]); // version, flags
        for w in [
            24,
            0,
            ty.len() as u32,
            ty.len() as u32,
            strings.len() as u32,
        ] {
            d.extend_from_slice(&w.to_le_bytes());
        }
        d.extend_from_slice(&ty);
        d.extend_from_slice(&strings);
        d
    }

    #[test]
    fn finds_direct_and_anonymous_union_fields() {
        let btf = Btf::parse(&sample()).unwrap();
        assert_eq!(btf.member_offset("s", "a").unwrap(), 0);
        assert_eq!(btf.member_offset("s", "b").unwrap(), 8);
        assert_eq!(btf.member_offset("s", "c").unwrap(), 8);
        assert!(btf.member_offset("s", "nope").is_err());
        assert!(btf.member_offset("nope", "a").is_err());
    }

    #[test]
    fn running_kernel_has_the_fields_the_probe_needs() {
        let Ok(btf) = Btf::from_sys_fs() else {
            return; // no BTF on this machine (CI container)
        };
        for (s, f) in [("file", "f_path"), ("file", "f_mode"), ("socket", "type")] {
            btf.member_offset(s, f).unwrap();
        }
    }
}
