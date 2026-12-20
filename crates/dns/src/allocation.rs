use anyhow::{Result, bail, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AllocationMode {
    #[default]
    Random,
    Sequential,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct FakeIp {
    pub ipv4_range: Vec<Ipv4Net>,
    pub ipv6_range: Vec<Ipv6Net>,
    pub mode: AllocationMode,
}

impl Default for FakeIp {
    fn default() -> Self {
        Self {
            ipv4_range: vec!["198.18.0.0/15".parse().unwrap()],
            ipv6_range: vec!["2001:2::/64".parse().unwrap()],
            mode: AllocationMode::Random,
        }
    }
}

impl FakeIp {
    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => self.ipv4_range.iter().any(|net| net.contains(&ip)),
            IpAddr::V6(ip) => self.ipv6_range.iter().any(|net| net.contains(&ip)),
        }
    }

    pub fn all_ranges(&self) -> Vec<IpNet> {
        self.ranges().collect()
    }

    pub(super) fn ranges(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.ipv4_range
            .iter()
            .copied()
            .map(IpNet::V4)
            .chain(self.ipv6_range.iter().copied().map(IpNet::V6))
    }

    pub(super) fn from_ranges(ranges: Vec<IpNet>) -> Self {
        let mut config = Self {
            ipv4_range: vec![],
            ipv6_range: vec![],
            mode: AllocationMode::default(),
        };
        for net in ranges {
            match net {
                IpNet::V4(n) => config.ipv4_range.push(n),
                IpNet::V6(n) => config.ipv6_range.push(n),
            }
        }
        config
    }

    pub(super) fn spaces(&self) -> Result<(AddressSpace, AddressSpace)> {
        ensure!(
            self.ranges().next().is_some(),
            "fake-ip requires at least one active address range"
        );
        let mut v4 = AddressSpace::default();
        let mut v6 = AddressSpace::default();
        for net in self.ranges() {
            let net = net.trunc();
            let space = match net {
                IpNet::V4(_) => &mut v4,
                IpNet::V6(n) => {
                    // IPv4-mapped addresses are normalized before reverse lookup.
                    ensure!(
                        !n.contains(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped())
                            && n.network().to_ipv4_mapped().is_none(),
                        "IPv4-mapped IPv6 range: {n}"
                    );
                    &mut v6
                }
            };
            ensure!(
                !space
                    .segments
                    .iter()
                    .any(|(other, _)| other.contains(&net.network())
                        || net.contains(&other.network())),
                "overlapping fake-ip range: {net}"
            );
            // Reserve the first two and last addresses in each subnet.
            let span = match net {
                IpNet::V4(n) => u128::from(u32::from(n.broadcast()) - u32::from(n.network())),
                IpNet::V6(n) => u128::from(n.broadcast()) - u128::from(n.network()),
            };
            ensure!(span >= 3, "fake-ip range too small: {net}");
            space.size += span - 2;
            space.segments.push((net, space.size));
        }
        Ok((v4, v6))
    }

    pub(super) fn validate(&self) -> Result<()> {
        self.spaces().map(|_| ())
    }
}

/// Cumulative exclusive ends make even a /64 inexpensive to sample.
#[derive(Default)]
pub(super) struct AddressSpace {
    segments: Vec<(IpNet, u128)>,
    pub(super) size: u128,
}

impl AddressSpace {
    pub(super) fn at(&self, index: u128) -> IpAddr {
        let pos = self.segments.partition_point(|(_, end)| *end <= index);
        let start = if pos == 0 {
            0
        } else {
            self.segments[pos - 1].1
        };
        let offset = index - start + 2;
        match self.segments[pos].0 {
            IpNet::V4(n) => Ipv4Addr::from(u32::from(n.network()) + offset as u32).into(),
            IpNet::V6(n) => Ipv6Addr::from(u128::from(n.network()) + offset).into(),
        }
    }

    pub(super) fn allocate(
        &self,
        tx: &Connection,
        mode: AllocationMode,
        occupied: i64,
    ) -> Result<IpAddr> {
        ensure!(self.size > 0, "address family disabled");
        let (lookup, count, read, write) = match self.segments[0].0 {
            IpNet::V4(_) => (
                "SELECT 1 FROM leases WHERE ipv4=?1",
                "SELECT count(*) FROM leases WHERE ipv4 IS NOT NULL",
                "SELECT CAST(cursor AS TEXT) FROM pool WHERE id=1",
                "UPDATE pool SET cursor=?1 WHERE id=1",
            ),
            IpNet::V6(_) => (
                "SELECT 1 FROM leases WHERE ipv6=?1",
                "SELECT count(*) FROM leases WHERE ipv6 IS NOT NULL",
                "SELECT cursor6 FROM pool WHERE id=1",
                "UPDATE pool SET cursor6=?1 WHERE id=1",
            ),
        };
        // When a family may be full, count its indexed addresses once instead
        // of executing one query per candidate across the entire pool.
        if occupied as u128 >= self.size {
            let assigned: i64 = tx.query_row(count, [], |row| row.get(0))?;
            ensure!((assigned as u128) < self.size, "no free fake IP");
        }
        let mut used = tx.prepare_cached(lookup)?;
        let start = match mode {
            AllocationMode::Sequential => {
                tx.query_row(read, [], |row| row.get::<_, String>(0))?
                    .parse::<u128>()?
                    % self.size
            }
            AllocationMode::Random => {
                // Retry collisions independently before a bounded search in dense pools.
                for _ in 0..16 {
                    let ip = self.at(rand::random_range(0..self.size));
                    if !used.exists([ip.to_string()])? {
                        return Ok(ip);
                    }
                }
                rand::random_range(0..self.size)
            }
        };
        let mut index = start;
        // A domain occupies at most one address in this family, including flushed leases.
        for _ in 0..self.size.min(occupied as u128 + 1) {
            let ip = self.at(index);
            index = (index + 1) % self.size;
            if !used.exists([ip.to_string()])? {
                if mode == AllocationMode::Sequential {
                    tx.execute(write, [index.to_string()])?;
                }
                return Ok(ip);
            }
        }
        bail!("no free fake IP")
    }
}
