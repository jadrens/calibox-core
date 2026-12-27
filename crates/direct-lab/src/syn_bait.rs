use crate::config::{MAX_SYN_BAIT_LEN, SynBaitOptions, SynBaitPayload};
use anyhow::{Result, bail, ensure};
use calibox_transport::net::{BindOptions, Congestion, HappyEyeballs};
use rand::RngCore;
use std::net::{IpAddr, SocketAddr};
use tokio::net::TcpStream;

/// Built-in pure-UAPI `tc/egress` eBPF object compiled from `tools/kernel/ebpf/syn-bait/syn_bait.c`.
pub const BUILTIN_SYN_BAIT_ELF: &[u8] = include_bytes!("../bpf/syn_bait.o");

pub const SYN_BAIT_MAP_MAX_ENTRIES: u32 = 4096;

pub const NLMSG_HDRLEN: usize = 16;
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLMSG_ERROR: u16 = 2;

pub const RTM_NEWQDISC: u16 = 36;
pub const RTM_NEWTFILTER: u16 = 44;
pub const RTM_DELTFILTER: u16 = 45;

pub const TC_H_CLSACT: u32 = 0xffff_fff1;
pub const TC_H_CLSACT_HANDLE: u32 = 0xffff_0000;
pub const TC_H_MIN_EGRESS: u32 = 0xfff3;
pub const TC_EGRESS_PARENT: u32 = (TC_H_CLSACT_HANDLE) | TC_H_MIN_EGRESS;

pub const ETH_P_ALL: u16 = 0x0003;
pub const TCA_KIND: u16 = 1;
pub const TCA_OPTIONS: u16 = 2;
pub const TCA_BPF_FD: u16 = 6;
pub const TCA_BPF_NAME: u16 = 7;
pub const TCA_BPF_FLAGS: u16 = 8;
pub const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1 << 0;

pub const SYN_BAIT_FILTER_HANDLE: u32 = 1;

/// BPF map key matching `struct syn_bait_key` in `bpf/syn_bait.c`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynBaitKey {
    pub src_port: [u8; 2],
    pub dst_port: [u8; 2],
    pub is_ipv6: u8,
    pub pad: [u8; 3],
}

impl SynBaitKey {
    pub fn new(src_port: u16, dst_port: u16, is_ipv6: bool) -> Self {
        Self {
            src_port: src_port.to_be_bytes(),
            dst_port: dst_port.to_be_bytes(),
            is_ipv6: u8::from(is_ipv6),
            pad: [0; 3],
        }
    }
}

/// BPF map value matching `struct syn_bait_val` in `bpf/syn_bait.c`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynBaitVal {
    pub len: u16,
    pub pad: u16,
    pub data: [u8; MAX_SYN_BAIT_LEN],
}

impl SynBaitVal {
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        ensure!(
            (1..=MAX_SYN_BAIT_LEN).contains(&bytes.len()),
            "syn-bait payload length {} must be between 1 and {MAX_SYN_BAIT_LEN}",
            bytes.len()
        );
        let mut data = [0u8; MAX_SYN_BAIT_LEN];
        data[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            len: bytes.len() as u16,
            pad: 0,
            data,
        })
    }
}

/// Generate a zero-padded `SynBaitVal` according to `options`.
pub fn build_syn_bait_value(options: &SynBaitOptions) -> SynBaitVal {
    let mut data = [0u8; MAX_SYN_BAIT_LEN];
    let len = match &options.payload {
        SynBaitPayload::Tls => {
            let target_len = options.length.clamp(1, MAX_SYN_BAIT_LEN);
            // Minimal TLS 1.x ClientHello-like record prefix padded deterministically.
            const TLS_TEMPLATE: [u8; 64] = [
                0x16, 0x03, 0x01, 0x00, 0x3b, // TLS Handshake record header
                0x01, 0x00, 0x00, 0x37, // ClientHello header
                0x03, 0x03, // legacy_version TLS 1.2
                // 32-byte random-looking filler + trailing zeros/params
                0x53, 0x79, 0x6e, 0x42, 0x61, 0x69, 0x74, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05,
                0x06, 0x07, 0x08, 0x09, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            data[..target_len].copy_from_slice(&TLS_TEMPLATE[..target_len]);
            target_len
        }
        SynBaitPayload::Random => {
            let target_len = options.length.clamp(1, MAX_SYN_BAIT_LEN);
            rand::thread_rng().fill_bytes(&mut data[..target_len]);
            target_len
        }
        SynBaitPayload::Hex(bytes) => {
            let target_len = bytes.len().clamp(1, MAX_SYN_BAIT_LEN);
            data[..target_len].copy_from_slice(&bytes[..target_len]);
            target_len
        }
    };
    SynBaitVal {
        len: len as u16,
        pad: 0,
        data,
    }
}

/// Stable filter priority in `49152..59152`, avoiding `adtp_mimic` (`20000..45000`).
pub fn syn_bait_filter_prio(pid: u32) -> u16 {
    (49_152 + (pid % 10_000)) as u16
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

fn read_cstr(table: &[u8], offset: usize) -> Option<&str> {
    let rem = table.get(offset..)?;
    let nul = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
    std::str::from_utf8(&rem[..nul]).ok()
}

/// Extract the `tc/egress` BPF program section from an ELF64-LE BPF object and relocate
/// `LD_IMM64` instructions referencing `syn_bait_map` (`R_BPF_64_64`) to `map_fd`.
pub fn extract_and_relocate_syn_bait_prog(elf: &[u8], map_fd: i32) -> Result<(Vec<u8>, usize)> {
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const SHT_SYMTAB: u32 = 2;
    const SHT_REL: u32 = 9;
    const R_BPF_64_64: u32 = 1;
    const BPF_LD_IMM64: u8 = 0x18;
    const BPF_PSEUDO_MAP_FD: u8 = 1;

    ensure!(
        elf.len() >= 64 && &elf[..4] == b"\x7fELF",
        "invalid ELF header for syn-bait BPF object"
    );
    ensure!(
        elf[4] == ELFCLASS64 && elf[5] == ELFDATA2LSB,
        "syn-bait BPF object must be ELF64 little-endian"
    );

    let e_shoff =
        read_u64_le(elf, 40).ok_or_else(|| anyhow::anyhow!("truncated ELF e_shoff"))? as usize;
    let e_shentsize =
        read_u16_le(elf, 58).ok_or_else(|| anyhow::anyhow!("truncated ELF e_shentsize"))? as usize;
    let e_shnum =
        read_u16_le(elf, 60).ok_or_else(|| anyhow::anyhow!("truncated ELF e_shnum"))? as usize;
    let e_shstrndx =
        read_u16_le(elf, 62).ok_or_else(|| anyhow::anyhow!("truncated ELF e_shstrndx"))? as usize;

    ensure!(
        e_shentsize >= 64 && e_shstrndx < e_shnum,
        "invalid ELF section table"
    );

    let sh_slice = |idx: usize| -> Result<&[u8]> {
        let start = e_shoff
            .checked_add(
                idx.checked_mul(e_shentsize)
                    .ok_or_else(|| anyhow::anyhow!("ELF overflow"))?,
            )
            .ok_or_else(|| anyhow::anyhow!("ELF overflow"))?;
        let end = start
            .checked_add(e_shentsize)
            .ok_or_else(|| anyhow::anyhow!("ELF overflow"))?;
        elf.get(start..end)
            .ok_or_else(|| anyhow::anyhow!("ELF section header {idx} out of bounds"))
    };

    let shstr_hdr = sh_slice(e_shstrndx)?;
    let shstr_off = read_u64_le(shstr_hdr, 24)
        .ok_or_else(|| anyhow::anyhow!("invalid shstrtab offset"))? as usize;
    let shstr_sz = read_u64_le(shstr_hdr, 32)
        .ok_or_else(|| anyhow::anyhow!("invalid shstrtab size"))? as usize;
    let shstrtab = elf
        .get(shstr_off..shstr_off.saturating_add(shstr_sz))
        .ok_or_else(|| anyhow::anyhow!("shstrtab out of bounds"))?;

    let mut prog_shndx = None;
    let mut prog_bytes = None;
    for idx in 0..e_shnum {
        let sh = sh_slice(idx)?;
        let name_off =
            read_u32_le(sh, 0).ok_or_else(|| anyhow::anyhow!("invalid sh_name"))? as usize;
        if read_cstr(shstrtab, name_off) == Some("tc/egress") {
            let off =
                read_u64_le(sh, 24).ok_or_else(|| anyhow::anyhow!("invalid sh_offset"))? as usize;
            let sz =
                read_u64_le(sh, 32).ok_or_else(|| anyhow::anyhow!("invalid sh_size"))? as usize;
            ensure!(
                sz > 0 && sz.is_multiple_of(8),
                "tc/egress section size {sz} invalid"
            );
            let end = off
                .checked_add(sz)
                .ok_or_else(|| anyhow::anyhow!("tc/egress overflow"))?;
            prog_bytes = Some(
                elf.get(off..end)
                    .ok_or_else(|| anyhow::anyhow!("tc/egress out of bounds"))?
                    .to_vec(),
            );
            prog_shndx = Some(idx as u32);
            break;
        }
    }

    let prog_shndx =
        prog_shndx.ok_or_else(|| anyhow::anyhow!("ELF section 'tc/egress' not found"))?;
    let mut insns = prog_bytes.expect("checked above");
    let mut reloc_count = 0usize;

    for idx in 0..e_shnum {
        let sh = sh_slice(idx)?;
        let sh_type = read_u32_le(sh, 4).ok_or_else(|| anyhow::anyhow!("invalid sh_type"))?;
        if sh_type != SHT_REL {
            continue;
        }
        let rel_info = read_u32_le(sh, 44).ok_or_else(|| anyhow::anyhow!("invalid rel sh_info"))?;
        let name_off =
            read_u32_le(sh, 0).ok_or_else(|| anyhow::anyhow!("invalid sh_name"))? as usize;
        if rel_info != prog_shndx && read_cstr(shstrtab, name_off) != Some(".reltc/egress") {
            continue;
        }

        let rel_off =
            read_u64_le(sh, 24).ok_or_else(|| anyhow::anyhow!("invalid rel offset"))? as usize;
        let rel_sz =
            read_u64_le(sh, 32).ok_or_else(|| anyhow::anyhow!("invalid rel size"))? as usize;
        let symtab_idx =
            read_u32_le(sh, 40).ok_or_else(|| anyhow::anyhow!("invalid rel sh_link"))? as usize;
        let rel_entsize =
            read_u64_le(sh, 56).ok_or_else(|| anyhow::anyhow!("invalid rel entsize"))? as usize;
        ensure!(
            rel_entsize >= 16,
            "invalid Elf64_Rel entry size {rel_entsize}"
        );

        let sym_sh = sh_slice(symtab_idx)?;
        ensure!(
            read_u32_le(sym_sh, 4) == Some(SHT_SYMTAB),
            "relocation link does not point to SHT_SYMTAB"
        );
        let sym_off =
            read_u64_le(sym_sh, 24).ok_or_else(|| anyhow::anyhow!("invalid sym off"))? as usize;
        let sym_sz =
            read_u64_le(sym_sh, 32).ok_or_else(|| anyhow::anyhow!("invalid sym sz"))? as usize;
        let strtab_idx = read_u32_le(sym_sh, 40)
            .ok_or_else(|| anyhow::anyhow!("invalid sym strtab link"))?
            as usize;
        let sym_entsize =
            read_u64_le(sym_sh, 56).ok_or_else(|| anyhow::anyhow!("invalid sym entsize"))? as usize;
        ensure!(
            sym_entsize >= 24,
            "invalid Elf64_Sym entry size {sym_entsize}"
        );
        let symtab = elf
            .get(sym_off..sym_off.saturating_add(sym_sz))
            .ok_or_else(|| anyhow::anyhow!("symtab out of bounds"))?;

        let str_sh = sh_slice(strtab_idx)?;
        let str_off =
            read_u64_le(str_sh, 24).ok_or_else(|| anyhow::anyhow!("invalid str off"))? as usize;
        let str_sz =
            read_u64_le(str_sh, 32).ok_or_else(|| anyhow::anyhow!("invalid str sz"))? as usize;
        let strtab = elf
            .get(str_off..str_off.saturating_add(str_sz))
            .ok_or_else(|| anyhow::anyhow!("strtab out of bounds"))?;

        let rel_sec = elf
            .get(rel_off..rel_off.saturating_add(rel_sz))
            .ok_or_else(|| anyhow::anyhow!("relocation section out of bounds"))?;

        let mut pos = 0usize;
        while pos + rel_entsize <= rel_sec.len() {
            let r_offset = read_u64_le(rel_sec, pos).unwrap() as usize;
            let r_info = read_u64_le(rel_sec, pos + 8).unwrap();
            let r_type = (r_info & 0xffff_ffff) as u32;
            let r_sym = (r_info >> 32) as usize;
            pos += rel_entsize;

            let sym_pos = r_sym
                .checked_mul(sym_entsize)
                .ok_or_else(|| anyhow::anyhow!("sym index overflow"))?;
            let st_name = read_u32_le(symtab, sym_pos)
                .ok_or_else(|| anyhow::anyhow!("sym out of bounds"))?
                as usize;
            if read_cstr(strtab, st_name) != Some("syn_bait_map") {
                continue;
            }
            ensure!(
                r_type == R_BPF_64_64,
                "unsupported relocation type {r_type} for syn_bait_map"
            );
            ensure!(
                r_offset + 16 <= insns.len(),
                "relocation offset {r_offset} exceeds tc/egress size {}",
                insns.len()
            );
            ensure!(
                insns[r_offset] == BPF_LD_IMM64,
                "expected LD_IMM64 (0x18) at offset {r_offset}, got 0x{:02x}",
                insns[r_offset]
            );
            insns[r_offset + 1] = (insns[r_offset + 1] & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
            insns[r_offset + 4..r_offset + 8].copy_from_slice(&map_fd.to_le_bytes());
            insns[r_offset + 12..r_offset + 16].fill(0);
            reloc_count += 1;
        }
    }

    ensure!(
        reloc_count >= 1,
        "no R_BPF_64_64 relocation for syn_bait_map found in tc/egress"
    );
    Ok((insns, reloc_count))
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn push_nlattr(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let nla_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
}

fn finish_nlmsg(msg_type: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let total_len = (NLMSG_HDRLEN + payload.len()) as u32;
    let mut msg = Vec::with_capacity(total_len as usize);
    msg.extend_from_slice(&total_len.to_ne_bytes());
    msg.extend_from_slice(&msg_type.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    msg.extend_from_slice(payload);
    msg
}

fn push_tcmsg(buf: &mut Vec<u8>, ifindex: u32, handle: u32, parent: u32, info: u32) {
    buf.push(0); // tcm_family = AF_UNSPEC
    buf.push(0); // tcm__pad1
    buf.extend_from_slice(&0u16.to_ne_bytes()); // tcm__pad2
    buf.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    buf.extend_from_slice(&handle.to_ne_bytes());
    buf.extend_from_slice(&parent.to_ne_bytes());
    buf.extend_from_slice(&info.to_ne_bytes());
}

/// Build a `NETLINK_ROUTE` `RTM_NEWQDISC` message adding the `clsact` qdisc on `ifindex`.
pub fn build_clsact_qdisc_msg(ifindex: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(40);
    push_tcmsg(&mut payload, ifindex, TC_H_CLSACT_HANDLE, TC_H_CLSACT, 0);
    push_nlattr(&mut payload, TCA_KIND, b"clsact\0");
    finish_nlmsg(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        1,
        &payload,
    )
}

/// Build a `NETLINK_ROUTE` `RTM_NEWTFILTER` message attaching a direct-action `cls_bpf` egress filter.
pub fn build_cls_bpf_filter_msg(ifindex: u32, prio: u16, handle: u32, prog_fd: i32) -> Vec<u8> {
    let tcm_info = ((prio as u32) << 16) | (u16::to_be(ETH_P_ALL) as u32);
    let mut payload = Vec::with_capacity(96);
    push_tcmsg(&mut payload, ifindex, handle, TC_EGRESS_PARENT, tcm_info);
    push_nlattr(&mut payload, TCA_KIND, b"bpf\0");

    let mut opts = Vec::with_capacity(48);
    push_nlattr(&mut opts, TCA_BPF_FD, &(prog_fd as u32).to_ne_bytes());
    push_nlattr(&mut opts, TCA_BPF_NAME, b"direct_lab_syn\0");
    push_nlattr(
        &mut opts,
        TCA_BPF_FLAGS,
        &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes(),
    );
    push_nlattr(&mut payload, TCA_OPTIONS, &opts);

    finish_nlmsg(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        2,
        &payload,
    )
}

/// Build a `NETLINK_ROUTE` `RTM_DELTFILTER` message deleting only our egress `cls_bpf` filter.
pub fn build_del_tfilter_msg(ifindex: u32, prio: u16, handle: u32) -> Vec<u8> {
    let tcm_info = ((prio as u32) << 16) | (u16::to_be(ETH_P_ALL) as u32);
    let mut payload = Vec::with_capacity(32);
    push_tcmsg(&mut payload, ifindex, handle, TC_EGRESS_PARENT, tcm_info);
    finish_nlmsg(RTM_DELTFILTER, NLM_F_REQUEST | NLM_F_ACK, 3, &payload)
}

fn csum_add(mut acc: u32, bytes: &[u8]) -> u32 {
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        acc += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let &[odd] = chunks.remainder() {
        acc += u32::from(u16::from_be_bytes([odd, 0]));
    }
    acc
}

fn csum_finish(mut acc: u32) -> [u8; 2] {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    (!(acc as u16)).to_be_bytes()
}

/// Append `bait` (`1..=MAX_SYN_BAIT_LEN` bytes) to a pure 0-payload IPv4 or IPv6 TCP `SYN` packet
/// and recompute full L3/L4 checksums, matching `tools/kernel/ebpf/syn-bait/syn_bait.c`.
pub fn append_syn_bait(pkt: &[u8], bait: &[u8]) -> Option<Vec<u8>> {
    const IPPROTO_TCP: u8 = 6;
    const IP_MF_OFFSET_MASK: u16 = 0x3fff;
    const TCP_FIN: u8 = 0x01;
    const TCP_SYN: u8 = 0x02;
    const TCP_RST: u8 = 0x04;
    const TCP_ACK: u8 = 0x10;

    if !(1..=MAX_SYN_BAIT_LEN).contains(&bait.len()) {
        return None;
    }
    let first = *pkt.first()?;
    let (is_ipv6, l4_off) = match first >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if !(20..=60).contains(&ihl) || pkt.len() < ihl + 20 || pkt[9] != IPPROTO_TCP {
                return None;
            }
            let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag_off & IP_MF_OFFSET_MASK) != 0 {
                return None;
            }
            let tot_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if tot_len != pkt.len() {
                return None;
            }
            (false, ihl)
        }
        6 => {
            if pkt.len() < 40 + 20 || pkt[6] != IPPROTO_TCP {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if 40 + payload_len != pkt.len() {
                return None;
            }
            (true, 40)
        }
        _ => return None,
    };

    let tcph = pkt.get(l4_off..)?;
    if tcph.len() < 20 {
        return None;
    }
    let flags = tcph[13];
    if (flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) != TCP_SYN {
        return None;
    }
    let tcph_len = usize::from(tcph[12] >> 4) * 4;
    if !(20..=60).contains(&tcph_len) || l4_off + tcph_len != pkt.len() {
        return None;
    }

    let new_total = pkt.len().checked_add(bait.len())?;
    let tcp_total_len = tcph_len + bait.len();
    if (!is_ipv6 && new_total > usize::from(u16::MAX))
        || (is_ipv6 && tcp_total_len > usize::from(u16::MAX))
    {
        return None;
    }

    let mut out = Vec::with_capacity(new_total);
    out.extend_from_slice(pkt);
    out.extend_from_slice(bait);

    let pseudo = if !is_ipv6 {
        out[2..4].copy_from_slice(&(new_total as u16).to_be_bytes());
        out[10..12].fill(0);
        let ip_csum = csum_finish(csum_add(0, &out[..l4_off]));
        out[10..12].copy_from_slice(&ip_csum);

        let mut acc = csum_add(0, &out[12..20]);
        acc = csum_add(acc, &[0, IPPROTO_TCP]);
        csum_add(acc, &(tcp_total_len as u16).to_be_bytes())
    } else {
        out[4..6].copy_from_slice(&(tcp_total_len as u16).to_be_bytes());

        let mut acc = csum_add(0, &out[8..40]);
        acc = csum_add(acc, &(tcp_total_len as u32).to_be_bytes());
        csum_add(acc, &[0, 0, 0, IPPROTO_TCP])
    };

    out[l4_off + 16..l4_off + 18].fill(0);
    let tcp_csum = csum_finish(csum_add(pseudo, &out[l4_off..]));
    out[l4_off + 16..l4_off + 18].copy_from_slice(&tcp_csum);
    Some(out)
}

/// Narrow WinDivert filter matching only pure 0-payload outbound TCP `SYN` segments of one connection.
pub fn build_windivert_syn_filter(local_ip: IpAddr, local_port: u16, remote: SocketAddr) -> String {
    use std::fmt::Write as _;

    let local_ip = local_ip.to_canonical();
    let remote_ip = remote.ip().to_canonical();
    let mut filter = String::with_capacity(192);
    match remote_ip {
        IpAddr::V4(dst) => {
            filter.push_str("outbound and ip and tcp");
            if let IpAddr::V4(src) = local_ip
                && !src.is_unspecified()
            {
                let _ = write!(filter, " and ip.SrcAddr == {src}");
            }
            let _ = write!(
                filter,
                " and ip.DstAddr == {dst} and tcp.SrcPort == {local_port} and tcp.DstPort == {}",
                remote.port()
            );
        }
        IpAddr::V6(dst) => {
            filter.push_str("outbound and ipv6 and tcp");
            if let IpAddr::V6(src) = local_ip
                && !src.is_unspecified()
            {
                let _ = write!(filter, " and ipv6.SrcAddr == {src}");
            }
            let _ = write!(
                filter,
                " and ipv6.DstAddr == {dst} and tcp.SrcPort == {local_port} and tcp.DstPort == {}",
                remote.port()
            );
        }
    }
    filter
        .push_str(" and tcp.Syn and !tcp.Ack and !tcp.Rst and !tcp.Fin and tcp.PayloadLength == 0");
    filter
}

pub fn format_windows_syn_bait_error(err: &impl std::fmt::Display) -> String {
    format!(
        "syn-bait requires administrator rights and WinDivert.dll and WinDivert64.sys next to calibox-core.exe: {err}"
    )
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::{
        collections::HashMap,
        ffi::{CStr, CString},
        io,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        sync::{Arc, Mutex},
    };

    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_LINK_CREATE: libc::c_long = 28;

    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
    const BPF_TCX_EGRESS: u32 = 47;
    const BPF_ANY: u64 = 0;

    fn bpf_map_create_hash(
        key_size: u32,
        value_size: u32,
        max_entries: u32,
    ) -> io::Result<OwnedFd> {
        #[repr(C)]
        struct BpfMapCreateAttr {
            map_type: u32,
            key_size: u32,
            value_size: u32,
            max_entries: u32,
            map_flags: u32,
            inner_map_fd: u32,
            numa_node: u32,
            map_name: [u8; 16],
        }
        let mut map_name = [0u8; 16];
        map_name[..12].copy_from_slice(b"syn_bait_map");
        let attr = BpfMapCreateAttr {
            map_type: BPF_MAP_TYPE_HASH,
            key_size,
            value_size,
            max_entries,
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name,
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                (&attr as *const BpfMapCreateAttr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfMapCreateAttr>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn bpf_prog_load(prog_type: u32, insns: &[u8]) -> Result<OwnedFd> {
        const LICENSE: &[u8] = b"Dual MIT/GPL\0";
        #[repr(C)]
        struct BpfLoadAttr {
            prog_type: u32,
            insn_cnt: u32,
            insns: u64,
            license: u64,
            log_level: u32,
            log_size: u32,
            log_buf: u64,
            kern_version: u32,
            prog_flags: u32,
            prog_name: [u8; 16],
            prog_ifindex: u32,
            expected_attach_type: u32,
        }
        let mut prog_name = [0u8; 16];
        prog_name[..8].copy_from_slice(b"syn_bait");

        let try_load = |log_buf: Option<&mut Vec<u8>>| -> io::Result<OwnedFd> {
            let (log_level, log_size, log_ptr) = match log_buf {
                Some(buf) => (1u32, buf.len() as u32, buf.as_mut_ptr() as usize as u64),
                None => (0, 0, 0),
            };
            let attr = BpfLoadAttr {
                prog_type,
                insn_cnt: (insns.len() / 8) as u32,
                insns: insns.as_ptr() as usize as u64,
                license: LICENSE.as_ptr() as usize as u64,
                log_level,
                log_size,
                log_buf: log_ptr,
                kern_version: 0,
                prog_flags: 0,
                prog_name,
                prog_ifindex: 0,
                expected_attach_type: 0,
            };
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    BPF_PROG_LOAD,
                    (&attr as *const BpfLoadAttr).cast::<libc::c_void>(),
                    std::mem::size_of::<BpfLoadAttr>(),
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
        };

        match try_load(None) {
            Ok(fd) => Ok(fd),
            Err(first_err) => {
                let mut log = vec![0u8; 65536];
                let _ = try_load(Some(&mut log));
                let nul = log.iter().position(|&b| b == 0).unwrap_or(log.len());
                let verifier_log = String::from_utf8_lossy(&log[..nul]).trim().to_owned();
                if verifier_log.is_empty() {
                    bail!("BPF_PROG_LOAD failed: {first_err}");
                }
                bail!("BPF_PROG_LOAD failed: {first_err}; verifier log: {verifier_log}");
            }
        }
    }

    fn bpf_link_create_tcx(prog_fd: RawFd, ifindex: u32) -> io::Result<OwnedFd> {
        #[repr(C)]
        struct BpfLinkCreateAttr {
            prog_fd: u32,
            target_ifindex: u32,
            attach_type: u32,
            flags: u32,
            _pad: [u8; 48],
        }
        let attr = BpfLinkCreateAttr {
            prog_fd: prog_fd as u32,
            target_ifindex: ifindex,
            attach_type: BPF_TCX_EGRESS,
            flags: 0,
            _pad: [0u8; 48],
        };
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_LINK_CREATE,
                (&attr as *const BpfLinkCreateAttr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfLinkCreateAttr>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn bpf_map_update_elem(map_fd: RawFd, key: &SynBaitKey, val: &SynBaitVal) -> io::Result<()> {
        #[repr(C)]
        struct BpfMapElemAttr {
            map_fd: u32,
            _pad: u32,
            key: u64,
            value: u64,
            flags: u64,
        }
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: std::ptr::from_ref(key) as usize as u64,
            value: std::ptr::from_ref(val) as usize as u64,
            flags: BPF_ANY,
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_UPDATE_ELEM,
                (&attr as *const BpfMapElemAttr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfMapElemAttr>(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn bpf_map_delete_elem(map_fd: RawFd, key: &SynBaitKey) -> io::Result<()> {
        #[repr(C)]
        struct BpfMapElemAttr {
            map_fd: u32,
            _pad: u32,
            key: u64,
            value: u64,
            flags: u64,
        }
        let attr = BpfMapElemAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: std::ptr::from_ref(key) as usize as u64,
            value: 0,
            flags: 0,
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_DELETE_ELEM,
                (&attr as *const BpfMapElemAttr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfMapElemAttr>(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn netlink_send_ack(msg: &[u8]) -> io::Result<()> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let sock = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        let rc = unsafe {
            libc::bind(
                sock.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        let sent = unsafe {
            libc::send(
                sock.as_raw_fd(),
                msg.as_ptr().cast::<libc::c_void>(),
                msg.len(),
                0,
            )
        };
        if sent < 0 || sent as usize != msg.len() {
            return Err(io::Error::last_os_error());
        }

        let mut resp = [0u8; 4096];
        let n = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                resp.as_mut_ptr().cast::<libc::c_void>(),
                resp.len(),
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n < NLMSG_HDRLEN + 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink ACK",
            ));
        }
        let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
        if nlmsg_type != NLMSG_ERROR {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected netlink response type {nlmsg_type}"),
            ));
        }
        let errno = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
        if errno == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(-errno))
        }
    }

    enum AttachKind {
        TcxLink {
            _link_fd: OwnedFd,
        },
        LegacyClsBpf {
            ifindex: u32,
            prio: u16,
            handle: u32,
        },
    }

    impl Drop for AttachKind {
        fn drop(&mut self) {
            if let Self::LegacyClsBpf {
                ifindex,
                prio,
                handle,
            } = *self
            {
                let msg = build_del_tfilter_msg(ifindex, prio, handle);
                let _ = netlink_send_ack(&msg);
            }
        }
    }

    struct AttachedInterface {
        map_fd: OwnedFd,
        _prog_fd: OwnedFd,
        _attach: AttachKind,
    }

    impl AttachedInterface {
        fn attach(ifindex: u32, elf: &[u8]) -> Result<Self> {
            let map_fd = bpf_map_create_hash(
                std::mem::size_of::<SynBaitKey>() as u32,
                std::mem::size_of::<SynBaitVal>() as u32,
                SYN_BAIT_MAP_MAX_ENTRIES,
            )
            .map_err(|e| anyhow::anyhow!("BPF_MAP_CREATE failed (requires CAP_BPF): {e}"))?;

            let (insns, _relocs) = extract_and_relocate_syn_bait_prog(elf, map_fd.as_raw_fd())?;
            let prog_fd = bpf_prog_load(BPF_PROG_TYPE_SCHED_CLS, &insns)?;

            // Fast path: Linux 6.6+ TCX (`BPF_TCX_EGRESS`).
            let attach = match bpf_link_create_tcx(prog_fd.as_raw_fd(), ifindex) {
                Ok(link_fd) => AttachKind::TcxLink { _link_fd: link_fd },
                Err(tcx_err) => {
                    // Fallback for Linux 5.x kernels: pure-Rust NETLINK_ROUTE `clsact` + `cls_bpf`.
                    let qdisc_msg = build_clsact_qdisc_msg(ifindex);
                    match netlink_send_ack(&qdisc_msg) {
                        Ok(()) => {}
                        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                        Err(e) => bail!(
                            "syn-bait attach failed on ifindex {ifindex} (TCX: {tcx_err}; clsact: {e})"
                        ),
                    }
                    let prio = syn_bait_filter_prio(std::process::id());
                    let handle = SYN_BAIT_FILTER_HANDLE;
                    let filter_msg =
                        build_cls_bpf_filter_msg(ifindex, prio, handle, prog_fd.as_raw_fd());
                    netlink_send_ack(&filter_msg).map_err(|e| {
                        anyhow::anyhow!(
                            "syn-bait attach failed on ifindex {ifindex} (TCX: {tcx_err}; cls_bpf: {e})"
                        )
                    })?;
                    AttachKind::LegacyClsBpf {
                        ifindex,
                        prio,
                        handle,
                    }
                }
            };

            Ok(Self {
                map_fd,
                _prog_fd: prog_fd,
                _attach: attach,
            })
        }
    }

    struct MapEntryGuard {
        attached: Arc<AttachedInterface>,
        key: SynBaitKey,
    }

    impl Drop for MapEntryGuard {
        fn drop(&mut self) {
            let _ = bpf_map_delete_elem(self.attached.map_fd.as_raw_fd(), &self.key);
        }
    }

    pub struct SynBaitManager {
        options: SynBaitOptions,
        attached: Mutex<HashMap<u32, Arc<AttachedInterface>>>,
    }

    impl SynBaitManager {
        pub fn new(options: SynBaitOptions) -> Self {
            Self {
                options,
                attached: Mutex::new(HashMap::new()),
            }
        }

        fn ensure_attached(&self, ifindex: u32) -> Result<Arc<AttachedInterface>> {
            if let Some(existing) = self
                .attached
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&ifindex)
                .cloned()
            {
                return Ok(existing);
            }

            let custom_elf = match &self.options.ebpf_object {
                Some(path) => Some(std::fs::read(path).map_err(|e| {
                    anyhow::anyhow!(
                        "failed to read syn-bait ebpf-object {}: {e}",
                        path.display()
                    )
                })?),
                None => None,
            };
            let elf: &[u8] = custom_elf.as_deref().unwrap_or(BUILTIN_SYN_BAIT_ELF);
            let created = Arc::new(AttachedInterface::attach(ifindex, elf)?);

            let mut guard = self.attached.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get(&ifindex) {
                return Ok(existing.clone());
            }
            guard.insert(ifindex, created.clone());
            Ok(created)
        }

        fn resolve_ifindex(&self, dst: SocketAddr, bind: &BindOptions) -> Result<u32> {
            let explicit = self
                .options
                .ebpf_iface
                .as_deref()
                .or(bind.interface.as_deref());
            if let Some(iface) = explicit {
                return iface_to_index(iface);
            }
            if dst.ip().is_loopback() {
                return iface_to_index("lo");
            }
            let local_ip = probe_local_ip(dst)?;
            if let Some(ifindex) = find_ifindex_by_ip(local_ip)? {
                return Ok(ifindex);
            }
            bail!("unable to resolve egress interface for destination {dst}");
        }
    }

    fn iface_to_index(iface: &str) -> Result<u32> {
        let c = CString::new(iface).map_err(|_| anyhow::anyhow!("invalid interface name"))?;
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        ensure!(idx != 0, "network interface '{iface}' does not exist");
        Ok(idx)
    }

    fn probe_local_ip(dst: SocketAddr) -> Result<IpAddr> {
        let std_sock = std::net::UdpSocket::bind(if dst.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        })?;
        std_sock.connect(dst)?;
        Ok(std_sock.local_addr()?.ip())
    }

    fn find_ifindex_by_ip(target: IpAddr) -> Result<Option<u32>> {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut matched_name: Option<String> = None;
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
                let sa_family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                let matches = match target {
                    IpAddr::V4(want) if sa_family == libc::AF_INET => {
                        let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                        Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)) == want
                    }
                    IpAddr::V6(want) if sa_family == libc::AF_INET6 => {
                        let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                        Ipv6Addr::from(sin6.sin6_addr.s6_addr) == want
                    }
                    _ => false,
                };
                if matches {
                    let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                        .to_string_lossy()
                        .into_owned();
                    matched_name = Some(name);
                    break;
                }
            }
            cur = ifa.ifa_next;
        }
        unsafe { libc::freeifaddrs(ifap) };

        match matched_name {
            Some(name) => Ok(Some(iface_to_index(&name)?)),
            None => Ok(None),
        }
    }

    fn bind_device(fd: RawFd, iface: &str) -> io::Result<()> {
        let c = CString::new(iface)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c.as_ptr().cast::<libc::c_void>(),
                c.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub async fn connect_with_syn_bait(
        addresses: &[SocketAddr],
        options: &SynBaitOptions,
        happy_eyeballs: Option<&HappyEyeballs>,
        bind: &BindOptions,
        congestion: Option<&Congestion>,
        manager: &SynBaitManager,
    ) -> Result<TcpStream> {
        calibox_transport::net::check_capacity()?;
        let filtered = bind.filter_addresses(addresses)?;
        let ordered = match happy_eyeballs {
            Some(he) if filtered.len() > 1 => calibox_transport::net::interleave_addresses(
                filtered.as_slice(),
                he.prioritize_ipv6,
                he.interleave,
            ),
            _ => filtered,
        };
        ensure!(!ordered.is_empty(), "no resolved TCP address for syn-bait");

        let mut last_error: Option<anyhow::Error> = None;
        for addr in ordered {
            let ifindex = match manager.resolve_ifindex(addr, bind) {
                Ok(idx) => idx,
                Err(err) if options.fail_open => {
                    tracing::warn!(error = %err, %addr, "syn-bait unavailable; failing open");
                    return Ok(calibox_transport::net::connect_addresses_with_congestion(
                        addresses,
                        calibox_transport::net::Tfo::Off,
                        happy_eyeballs,
                        bind,
                        congestion,
                    )
                    .await?);
                }
                Err(err) => {
                    last_error = Some(err);
                    continue;
                }
            };

            let attached = match manager.ensure_attached(ifindex) {
                Ok(a) => a,
                Err(err) if options.fail_open => {
                    tracing::warn!(error = %err, ifindex, %addr, "syn-bait eBPF attach failed; failing open");
                    return Ok(calibox_transport::net::connect_addresses_with_congestion(
                        addresses,
                        calibox_transport::net::Tfo::Off,
                        happy_eyeballs,
                        bind,
                        congestion,
                    )
                    .await?);
                }
                Err(err) => {
                    last_error = Some(err);
                    continue;
                }
            };

            let socket = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            calibox_transport::net::apply_tcp_socket_buffers(&socket);
            calibox_transport::net::mark_with_bind(&socket, bind)?;
            if let Some(iface) = bind.interface.as_deref() {
                bind_device(socket.as_raw_fd(), iface)?;
            }

            let bind_addr = match addr {
                SocketAddr::V4(_) => {
                    SocketAddr::from((bind.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED), 0))
                }
                SocketAddr::V6(_) => {
                    SocketAddr::from((bind.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED), 0))
                }
            };
            socket.bind(bind_addr)?;
            let src_port = socket.local_addr()?.port();
            let key = SynBaitKey::new(src_port, addr.port(), addr.is_ipv6());
            let val = build_syn_bait_value(options);

            let _guard = match bpf_map_update_elem(attached.map_fd.as_raw_fd(), &key, &val) {
                Ok(()) => Some(MapEntryGuard {
                    attached: attached.clone(),
                    key,
                }),
                Err(err) if options.fail_open => {
                    tracing::warn!(error = %err, %addr, "syn-bait map update failed; failing open");
                    None
                }
                Err(err) => {
                    last_error = Some(err.into());
                    continue;
                }
            };

            match socket.connect(addr).await {
                Ok(stream) => {
                    calibox_transport::net::apply_tcp_stream_options(&stream);
                    return Ok(stream);
                }
                Err(err) => {
                    last_error = Some(err.into());
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("syn-bait connect failed")))
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use calibox_windows::windivert::Divert;
    use std::{
        io,
        net::{Ipv4Addr, Ipv6Addr},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
    };

    pub struct SynBaitManager {
        warned_fail_open: AtomicBool,
        intercepted_syns: Arc<AtomicU64>,
    }

    impl SynBaitManager {
        pub fn new(_options: SynBaitOptions) -> Self {
            Self {
                warned_fail_open: AtomicBool::new(false),
                intercepted_syns: Arc::new(AtomicU64::new(0)),
            }
        }

        pub fn intercepted_syns(&self) -> u64 {
            self.intercepted_syns.load(Ordering::Relaxed)
        }

        fn warn_fail_open_once(&self, err: &str) {
            if !self.warned_fail_open.swap(true, Ordering::Relaxed) {
                tracing::warn!("{err}; failing open");
            }
        }
    }

    fn divert_loop(divert: &Divert, bait: &[u8], counter: &AtomicU64) {
        let mut buf = [0u8; 2048];
        loop {
            let (n, mut addr) = match divert.recv(&mut buf) {
                Ok(Some(got)) => got,
                Ok(None) | Err(_) => return,
            };
            if let Some(modified) = append_syn_bait(&buf[..n], bait) {
                addr.set_checksums();
                if divert.send(&modified, &addr).is_ok() {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                let _ = divert.send(&buf[..n], &addr);
            }
        }
    }

    struct SynBaitGuard {
        divert: Option<Arc<Divert>>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl SynBaitGuard {
        fn start(filter: &str, bait: SynBaitVal, counter: Arc<AtomicU64>) -> io::Result<Self> {
            let divert = Arc::new(Divert::open(filter)?);
            let handle = divert.clone();
            let worker = std::thread::Builder::new()
                .name("syn-bait-divert".into())
                .spawn(move || {
                    let len = usize::from(bait.len).min(MAX_SYN_BAIT_LEN);
                    divert_loop(&handle, &bait.data[..len], &counter);
                })?;
            Ok(Self {
                divert: Some(divert),
                worker: Some(worker),
            })
        }

        async fn close(mut self) {
            if let Some(divert) = self.divert.take() {
                divert.shutdown();
                drop(divert);
            }
            if let Some(worker) = self.worker.take() {
                let _ = tokio::task::spawn_blocking(move || worker.join()).await;
            }
        }
    }

    impl Drop for SynBaitGuard {
        fn drop(&mut self) {
            if let Some(divert) = self.divert.take() {
                divert.shutdown();
            }
        }
    }

    pub async fn connect_with_syn_bait(
        addresses: &[SocketAddr],
        options: &SynBaitOptions,
        happy_eyeballs: Option<&HappyEyeballs>,
        bind: &BindOptions,
        congestion: Option<&Congestion>,
        manager: &SynBaitManager,
    ) -> Result<TcpStream> {
        calibox_transport::net::check_capacity()?;
        for (name, set) in [
            ("ebpf-iface", options.ebpf_iface.is_some()),
            ("ebpf-object", options.ebpf_object.is_some()),
        ] {
            if set {
                let msg = format!("syn-bait {name} is only supported on Linux");
                if options.fail_open {
                    manager.warn_fail_open_once(&msg);
                    return Ok(calibox_transport::net::connect_addresses_with_congestion(
                        addresses,
                        calibox_transport::net::Tfo::Off,
                        happy_eyeballs,
                        bind,
                        congestion,
                    )
                    .await?);
                }
                bail!("{msg}");
            }
        }

        let filtered = bind.filter_addresses(addresses)?;
        let ordered = match happy_eyeballs {
            Some(he) if filtered.len() > 1 => calibox_transport::net::interleave_addresses(
                filtered.as_slice(),
                he.prioritize_ipv6,
                he.interleave,
            ),
            _ => filtered,
        };
        ensure!(!ordered.is_empty(), "no resolved TCP address for syn-bait");

        let mut last_error: Option<anyhow::Error> = None;
        for raw_addr in ordered {
            let addr = SocketAddr::new(raw_addr.ip().to_canonical(), raw_addr.port());
            let socket = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            calibox_transport::net::apply_tcp_socket_buffers(&socket);
            calibox_transport::net::mark_with_bind(&socket, bind)?;
            if let Some(iface) = bind.interface.as_deref() {
                calibox_transport::net::bind_interface(&socket, iface)?;
            }

            let bind_addr = match addr {
                SocketAddr::V4(_) => {
                    SocketAddr::from((bind.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED), 0))
                }
                SocketAddr::V6(_) => {
                    SocketAddr::from((bind.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED), 0))
                }
            };
            socket.bind(bind_addr)?;
            let local_addr = socket.local_addr()?;
            let filter = build_windivert_syn_filter(local_addr.ip(), local_addr.port(), addr);
            let val = build_syn_bait_value(options);

            let guard = match SynBaitGuard::start(&filter, val, manager.intercepted_syns.clone()) {
                Ok(g) => g,
                Err(err) => {
                    let msg = format_windows_syn_bait_error(&err);
                    if options.fail_open {
                        manager.warn_fail_open_once(&msg);
                        return Ok(calibox_transport::net::connect_addresses_with_congestion(
                            addresses,
                            calibox_transport::net::Tfo::Off,
                            happy_eyeballs,
                            bind,
                            congestion,
                        )
                        .await?);
                    }
                    bail!("{msg}");
                }
            };

            if let Some(cc) = congestion {
                cc.prepare(&socket, addr);
            }
            let result = socket.connect(addr).await;
            guard.close().await;
            match result {
                Ok(stream) => {
                    calibox_transport::net::apply_tcp_stream_options(&stream);
                    return Ok(stream);
                }
                Err(err) => {
                    last_error = Some(err.into());
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("syn-bait connect failed")))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub struct SynBaitManager {
        warned_fail_open: AtomicBool,
    }

    impl SynBaitManager {
        pub fn new(_options: SynBaitOptions) -> Self {
            Self {
                warned_fail_open: AtomicBool::new(false),
            }
        }
    }

    pub async fn connect_with_syn_bait(
        addresses: &[SocketAddr],
        options: &SynBaitOptions,
        happy_eyeballs: Option<&HappyEyeballs>,
        bind: &BindOptions,
        congestion: Option<&Congestion>,
        manager: &SynBaitManager,
    ) -> Result<TcpStream> {
        if options.fail_open {
            if !manager.warned_fail_open.swap(true, Ordering::Relaxed) {
                tracing::warn!("syn-bait is only supported on Linux and Windows; failing open");
            }
            return Ok(calibox_transport::net::connect_addresses_with_congestion(
                addresses,
                calibox_transport::net::Tfo::Off,
                happy_eyeballs,
                bind,
                congestion,
            )
            .await?);
        }
        bail!("syn-bait requires Linux eBPF or Windows WinDivert (enable fail-open to fall back)")
    }
}

pub use platform::{SynBaitManager, connect_with_syn_bait};

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Needs an administrator, and WinDivert next to the test program.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "loads a driver"]
    async fn syn_bait_windivert_attaches_payload_and_cleans_up() {
        for listen in ["127.0.0.1:0", "[::1]:0"] {
            let listener = tokio::net::TcpListener::bind(listen).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 8];
                sock.read_exact(&mut buf).await.unwrap();
                sock.write_all(&buf).await.unwrap();
            });

            let options = SynBaitOptions {
                enable: true,
                length: 32,
                fail_open: false,
                ..Default::default()
            };
            let manager = SynBaitManager::new(options.clone());
            let mut stream = tokio::time::timeout(
                Duration::from_secs(5),
                connect_with_syn_bait(
                    &[addr],
                    &options,
                    None,
                    &BindOptions::default(),
                    None,
                    &manager,
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(
                manager.intercepted_syns() >= 1,
                "expected WinDivert to intercept SYN for {listen}"
            );
            stream.write_all(b"syn-bait").await.unwrap();
            let mut reply = [0u8; 8];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"syn-bait");
            server.await.unwrap();
        }

        // Concurrent syn-bait connections must not interfere with each other or plain sockets.
        const CONCURRENT: usize = 16;
        let bait_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bait_addr = bait_listener.local_addr().unwrap();
        let plain_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();

        let bait_server = tokio::spawn(async move {
            for _ in 0..CONCURRENT {
                let (mut sock, _) = bait_listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    sock.read_exact(&mut buf).await.unwrap();
                    sock.write_all(&buf).await.unwrap();
                });
            }
        });
        let plain_server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = plain_listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 5];
                    sock.read_exact(&mut buf).await.unwrap();
                    sock.write_all(&buf).await.unwrap();
                });
            }
        });

        let options = Arc::new(SynBaitOptions {
            enable: true,
            payload: SynBaitPayload::Hex(vec![0x16, 0x03, 0x01, 0x00, 0x20]),
            fail_open: false,
            ..Default::default()
        });
        let manager = Arc::new(SynBaitManager::new((*options).clone()));
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..CONCURRENT {
            let (opts, mgr) = (options.clone(), manager.clone());
            tasks.spawn(async move {
                let mut s = connect_with_syn_bait(
                    &[bait_addr],
                    &opts,
                    None,
                    &BindOptions::default(),
                    None,
                    &mgr,
                )
                .await
                .unwrap();
                let msg = (i as u32).to_be_bytes();
                s.write_all(&msg).await.unwrap();
                let mut got = [0u8; 4];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, msg);
            });
        }
        for _ in 0..4 {
            tasks.spawn(async move {
                let mut s = TcpStream::connect(plain_addr).await.unwrap();
                s.write_all(b"plain").await.unwrap();
                let mut got = [0u8; 5];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"plain");
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.unwrap();
        }
        bait_server.await.unwrap();
        plain_server.await.unwrap();
        assert!(manager.intercepted_syns() >= CONCURRENT as u64);

        // Error and timeout/cancellation paths close their WinDivert handles immediately.
        let closed_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_probe.local_addr().unwrap();
        drop(closed_probe);
        assert!(
            connect_with_syn_bait(
                &[closed_addr],
                &options,
                None,
                &BindOptions::default(),
                None,
                &manager,
            )
            .await
            .is_err()
        );
        let test_net: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let _ = tokio::time::timeout(
            Duration::from_millis(30),
            connect_with_syn_bait(
                &[test_net],
                &options,
                None,
                &BindOptions::default(),
                None,
                &manager,
            ),
        )
        .await;
    }
}
