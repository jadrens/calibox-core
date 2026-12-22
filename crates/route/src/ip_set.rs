use std::collections::HashMap;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::{IpMatcher, RoutePerf};

pub(crate) fn canonicalize_ipnet(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.addr().to_ipv4_mapped()
                && let Ok(v4_net) = ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net.trunc());
            }
            IpNet::V6(v6)
        }
        other => other,
    }
}

pub(crate) const HUGE_PAGE_BYTES: usize = 2 * 1024 * 1024;

/// Zero-initialized 2 MiB bitset backing `Dir24_8::full`.
/// On Linux/Android it tries a 2 MiB-aligned anonymous `mmap` with `MADV_HUGEPAGE`,
/// falling back to a boxed heap slice if mapping fails.
pub(crate) enum HugeBitset {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Mmap(std::ptr::NonNull<u64>),
    Heap(Box<[u64]>),
}

// SAFETY: `HugeBitset` exclusively owns its mapped or boxed 2 MiB region,
// and exposes it only through standard `&[u64]` / `&mut [u64]` borrows.
unsafe impl Send for HugeBitset {}
// SAFETY: Shared references only allow immutable reads from the owned region.
unsafe impl Sync for HugeBitset {}

impl HugeBitset {
    const WORDS: usize = HUGE_PAGE_BYTES / std::mem::size_of::<u64>();

    #[cfg(test)]
    pub(crate) fn new_zeroed() -> Self {
        Self::new(true)
    }

    pub(crate) fn new(use_huge_pages: bool) -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if use_huge_pages {
            const RESERVE_BYTES: usize = 2 * HUGE_PAGE_BYTES;
            // SAFETY: Anonymous private mapping of 4 MiB with no file descriptor.
            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    RESERVE_BYTES,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw != libc::MAP_FAILED {
                let raw_addr = raw as usize;
                let aligned = (raw_addr + HUGE_PAGE_BYTES - 1) & !(HUGE_PAGE_BYTES - 1);
                let head = aligned - raw_addr;
                if head > 0 {
                    // SAFETY: `raw_addr..aligned` is an unused leading prefix of our mapping.
                    unsafe {
                        libc::munmap(raw, head);
                    }
                }
                let tail_start = aligned + HUGE_PAGE_BYTES;
                let tail = (raw_addr + RESERVE_BYTES) - tail_start;
                if tail > 0 {
                    // SAFETY: `tail_start..raw_addr + RESERVE_BYTES` is an unused trailing suffix.
                    unsafe {
                        libc::munmap(tail_start as *mut libc::c_void, tail);
                    }
                }
                if let Some(ptr) = std::ptr::NonNull::new(aligned as *mut u64) {
                    // SAFETY: `aligned..aligned + HUGE_PAGE_BYTES` is mapped, page-aligned, and writable.
                    // Hinting THP is best-effort; ignore return code.
                    let _ = unsafe {
                        libc::madvise(
                            aligned as *mut libc::c_void,
                            HUGE_PAGE_BYTES,
                            libc::MADV_HUGEPAGE,
                        )
                    };
                    return Self::Mmap(ptr);
                }
                // SAFETY: Unreachable on Linux/Android, unmap if address 0 were ever returned.
                unsafe {
                    libc::munmap(aligned as *mut libc::c_void, HUGE_PAGE_BYTES);
                }
            }
        }
        let _ = use_huge_pages;
        Self::Heap(vec![0u64; Self::WORDS].into_boxed_slice())
    }
}

impl std::ops::Deref for HugeBitset {
    type Target = [u64];

    #[inline]
    fn deref(&self) -> &[u64] {
        match self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Mmap(ptr) => {
                // SAFETY: `ptr` points to a valid, exclusively owned, zero-initialized,
                // 2 MiB-aligned region of `Self::WORDS` `u64` elements.
                unsafe { std::slice::from_raw_parts(ptr.as_ptr(), Self::WORDS) }
            }
            Self::Heap(buf) => buf,
        }
    }
}

impl std::ops::DerefMut for HugeBitset {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u64] {
        match self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Mmap(ptr) => {
                // SAFETY: `&mut self` grants exclusive access to `Self::WORDS` initialized `u64`s.
                unsafe { std::slice::from_raw_parts_mut(ptr.as_ptr(), Self::WORDS) }
            }
            Self::Heap(buf) => buf,
        }
    }
}

impl Drop for HugeBitset {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Self::Mmap(ptr) = self {
            // SAFETY: `ptr` is the retained 2 MiB-aligned mapping of length `HUGE_PAGE_BYTES`.
            unsafe {
                libc::munmap(ptr.as_ptr().cast::<libc::c_void>(), HUGE_PAGE_BYTES);
            }
        }
    }
}

const _: () = assert!(Dir24_8::FULL_WORDS * std::mem::size_of::<u64>() == HUGE_PAGE_BYTES);

/// Compact 2-level DIR-24-8 table for IPv4 O(1) lookup:
/// - `full`: 2^24-bit (2 MiB) bitset marking fully covered `/24` prefixes.
/// - `partial_l16`: 2^16-bit (8 KiB) L1-cached summary marking `/16` blocks with `/25..=/32` entries.
/// - `partial`: sorted `(prefix24, [u64; 4])` bitmasks for partially covered `/24` prefixes.
pub(crate) struct Dir24_8 {
    full: HugeBitset,
    partial_l16: Box<[u64; 1024]>,
    partial: Vec<(u32, [u64; 4])>,
}

impl Dir24_8 {
    pub(crate) const FULL_WORDS: usize = 1 << 18; // 2^24 / 64 = 262,144 u64s = 2 MiB

    pub(crate) fn build(v4: &[(u32, u32)], use_huge_pages: bool) -> Self {
        let mut full = HugeBitset::new(use_huge_pages);
        let mut partial_map: HashMap<u32, [u64; 4]> = HashMap::new();

        #[inline]
        fn set_full_bit(full: &mut [u64], p24: u32) {
            let idx = p24 as usize;
            full[idx >> 6] |= 1u64 << (idx & 63);
        }

        fn set_full_range(full: &mut [u64], start_p24: u32, end_p24_exclusive: u32) {
            if start_p24 >= end_p24_exclusive {
                return;
            }
            let mut cur = start_p24 as usize;
            let end = end_p24_exclusive as usize;
            let head_end = (cur.div_ceil(64) * 64).min(end);
            while cur < head_end {
                full[cur >> 6] |= 1u64 << (cur & 63);
                cur += 1;
            }
            let bulk_end = end & !63;
            if cur < bulk_end {
                full[cur >> 6..bulk_end >> 6].fill(u64::MAX);
                cur = bulk_end;
            }
            while cur < end {
                full[cur >> 6] |= 1u64 << (cur & 63);
                cur += 1;
            }
        }

        fn mark_partial(map: &mut HashMap<u32, [u64; 4]>, p24: u32, lo: u8, hi: u8) {
            let mask = map.entry(p24).or_insert([0u64; 4]);
            for host in lo..=hi {
                let h = host as usize;
                mask[h >> 6] |= 1u64 << (h & 63);
            }
        }

        for &(start, end) in v4 {
            let start_p24 = start >> 8;
            let end_p24 = end >> 8;
            let start_host = (start & 0xff) as u8;
            let end_host = (end & 0xff) as u8;
            if start_p24 == end_p24 {
                if start_host == 0 && end_host == 255 {
                    set_full_bit(&mut full, start_p24);
                } else {
                    mark_partial(&mut partial_map, start_p24, start_host, end_host);
                }
            } else {
                if start_host == 0 {
                    set_full_bit(&mut full, start_p24);
                } else {
                    mark_partial(&mut partial_map, start_p24, start_host, 255);
                }
                set_full_range(&mut full, start_p24 + 1, end_p24);
                if end_host == 255 {
                    set_full_bit(&mut full, end_p24);
                } else {
                    mark_partial(&mut partial_map, end_p24, 0, end_host);
                }
            }
        }

        let mut partial_l16 = Box::new([0u64; 1024]);
        let mut partial = Vec::with_capacity(partial_map.len());
        for (p24, mask) in partial_map {
            if mask == [u64::MAX; 4] {
                set_full_bit(&mut full, p24);
            } else {
                let p16 = (p24 >> 8) as usize;
                partial_l16[p16 >> 6] |= 1u64 << (p16 & 63);
                partial.push((p24, mask));
            }
        }
        partial.sort_unstable_by_key(|&(p24, _)| p24);
        partial.shrink_to_fit();

        Self {
            full,
            partial_l16,
            partial,
        }
    }

    #[inline]
    pub(crate) fn contains(&self, ip: u32) -> bool {
        let p24 = (ip >> 8) as usize;
        if (self.full[p24 >> 6] >> (p24 & 63)) & 1 != 0 {
            return true;
        }
        let p16 = (ip >> 16) as usize;
        if (self.partial_l16[p16 >> 6] >> (p16 & 63)) & 1 == 0 {
            return false;
        }
        let p24_u32 = p24 as u32;
        if let Ok(idx) = self.partial.binary_search_by_key(&p24_u32, |&(k, _)| k) {
            let host = (ip & 0xff) as usize;
            (self.partial[idx].1[host >> 6] >> (host & 63)) & 1 != 0
        } else {
            false
        }
    }
}

fn lookup_v4_binary_search(set: &IpSet, ip: u32) -> bool {
    let idx = set.v4.partition_point(|&(start, _)| start <= ip);
    idx > 0 && ip <= set.v4[idx - 1].1
}

fn lookup_v4_dir24_8(set: &IpSet, ip: u32) -> bool {
    set.dir24_8
        .as_deref()
        .is_some_and(|table| table.contains(ip))
}

pub(crate) const DIR24_8_MIN_RANGES: usize = 64;

pub(crate) struct IpSet {
    #[cfg(test)]
    pub(crate) v4: Vec<(u32, u32)>,
    #[cfg(not(test))]
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    #[cfg(test)]
    pub(crate) dir24_8: Option<Box<Dir24_8>>,
    #[cfg(not(test))]
    dir24_8: Option<Box<Dir24_8>>,
    v4_lookup: fn(&IpSet, u32) -> bool,
}

impl IpSet {
    #[cfg(test)]
    pub(crate) fn new(nets: Vec<IpNet>) -> Self {
        Self::new_with_mode(nets, IpMatcher::BinarySearch)
    }

    #[cfg(test)]
    pub(crate) fn new_with_mode(nets: Vec<IpNet>, mode: IpMatcher) -> Self {
        Self::new_with_opts(nets, mode, DIR24_8_MIN_RANGES, true)
    }

    pub(crate) fn new_with_perf(nets: Vec<IpNet>, perf: &RoutePerf) -> Self {
        Self::new_with_opts(
            nets,
            perf.ip_matcher,
            perf.dir24_8_min_ranges,
            perf.huge_pages,
        )
    }

    fn new_with_opts(
        nets: Vec<IpNet>,
        mode: IpMatcher,
        dir24_8_min_ranges: usize,
        huge_pages: bool,
    ) -> Self {
        let nets: Vec<IpNet> = nets.into_iter().map(canonicalize_ipnet).collect();
        // Aggregation removes overlaps and sorts canonical prefixes.
        let aggregated = IpNet::aggregate(&nets);
        let mut v4: Vec<(u32, u32)> = Vec::new();
        let mut v6: Vec<(u128, u128)> = Vec::new();
        for net in aggregated {
            match net {
                IpNet::V4(n) => {
                    let start = u32::from(n.network());
                    let end = u32::from(n.broadcast());
                    if let Some(last) = v4.last_mut()
                        && last.1.saturating_add(1) >= start
                    {
                        last.1 = last.1.max(end);
                    } else {
                        v4.push((start, end));
                    }
                }
                IpNet::V6(n) => {
                    let start = u128::from(n.network());
                    let end = u128::from(n.broadcast());
                    if let Some(last) = v6.last_mut()
                        && last.1.saturating_add(1) >= start
                    {
                        last.1 = last.1.max(end);
                    } else {
                        v6.push((start, end));
                    }
                }
            }
        }
        v6.shrink_to_fit();
        let (dir24_8, v4_lookup) = if mode == IpMatcher::Dir24_8 && v4.len() >= dir24_8_min_ranges
        {
            let table = Box::new(Dir24_8::build(&v4, huge_pages));
            v4 = Vec::new();
            (Some(table), lookup_v4_dir24_8 as fn(&IpSet, u32) -> bool)
        } else {
            v4.shrink_to_fit();
            (None, lookup_v4_binary_search as fn(&IpSet, u32) -> bool)
        };
        Self {
            v4,
            v6,
            dir24_8,
            v4_lookup,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.dir24_8.is_none() && self.v6.is_empty()
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => (self.v4_lookup)(self, u32::from(v4)),
            IpAddr::V6(v6) => {
                let addr = u128::from(v6);
                let idx = self.v6.partition_point(|&(start, _)| start <= addr);
                idx > 0 && addr <= self.v6[idx - 1].1
            }
        }
    }
}
