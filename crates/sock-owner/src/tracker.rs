//! The loaded programs, and what is known about the processes they reported.

use crate::wire::{self, Answer, Now, Process};
use anyhow::{Context, Result, ensure};
use calibox_bpf::{Kernel, Object, prepare, sys, unpack};
use calibox_linux::{ProcessInfo, SocketOwner, process_by_pid};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::sync::Mutex;

const OBJECT: &[u8] = include_bytes!("../bpf/owner.bpf.o.gz");
const HOOKS: [(&str, u32, u32); 5] = [
    (
        "owner_create",
        sys::PROG_TYPE_CGROUP_SOCK,
        sys::ATTACH_CGROUP_SOCK_CREATE,
    ),
    (
        "owner_connect4",
        sys::PROG_TYPE_CGROUP_SOCK_ADDR,
        sys::ATTACH_CGROUP_CONNECT4,
    ),
    (
        "owner_connect6",
        sys::PROG_TYPE_CGROUP_SOCK_ADDR,
        sys::ATTACH_CGROUP_CONNECT6,
    ),
    (
        "owner_sendmsg4",
        sys::PROG_TYPE_CGROUP_SOCK_ADDR,
        sys::ATTACH_CGROUP_SENDMSG4,
    ),
    (
        "owner_sendmsg6",
        sys::PROG_TYPE_CGROUP_SOCK_ADDR,
        sys::ATTACH_CGROUP_SENDMSG6,
    ),
];
/// `/proc/self/ns/pid` of the initial PID namespace always has this inode.
const INITIAL_PID_NAMESPACE: u64 = 0xeffffffc;
const CAP_NET_ADMIN: u32 = 12;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;
const MAX_PROCESSES: usize = 1024;

pub struct Tracker {
    find: OwnedFd,
    /// Closing them detaches the programs.
    _links: Vec<OwnedFd>,
    processes: Mutex<HashMap<Process, ProcessInfo>>,
}

impl Tracker {
    pub fn load() -> Result<Self> {
        // The programs report PIDs of the initial namespace.
        ensure!(
            std::fs::metadata("/proc/self/ns/pid")?.ino() == INITIAL_PID_NAMESPACE,
            "calibox runs in a PID namespace"
        );
        ensure!(
            is_privileged(&std::fs::read_to_string("/proc/self/status")?),
            "needs CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN"
        );
        let cgroup = calibox_bpf::cgroup_root()?;
        let kernel = Kernel::read()?;
        let (find, programs) = load_programs(&kernel)?;
        // If one is refused, the others are detached again.
        let links = HOOKS
            .iter()
            .zip(&programs)
            .map(|((name, _, attach), program)| {
                sys::link_cgroup(&cgroup, program, *attach).with_context(|| {
                    format!("attaching {name}, which a program of others can prevent")
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            find,
            _links: links,
            processes: Mutex::default(),
        })
    }

    fn find(&self, source: SocketAddr, target: SocketAddr, udp: bool) -> Option<Answer> {
        let mut packet = wire::query(source, target, udp)?;
        sys::test_run(&self.find, &mut packet)
            .inspect_err(|error| tracing::debug!(%error, "eBPF process lookup failed"))
            .ok()?;
        wire::answer(&packet).filter(|a| !a.wildcard || is_local(source.ip()))
    }

    pub fn lookup(
        &self,
        source: SocketAddr,
        targets: impl IntoIterator<Item = SocketAddr>,
        network: &str,
        inspect_process: bool,
    ) -> Option<SocketOwner> {
        let udp = network == "udp";
        let (target, answer) = targets
            .into_iter()
            .find_map(|target| Some((target, self.find(source, target, udp)?)))?;
        let mut owner = SocketOwner {
            uid: answer.uid,
            path: None,
            name: None,
            gid: Some(answer.gid),
            mark: Some(answer.mark).filter(|mark| *mark != 0),
        };
        if inspect_process {
            let info = self.process(&answer, || self.find(source, target, udp))?;
            owner.path = info.path;
            owner.name = info.name;
        }
        Some(owner)
    }

    fn process(
        &self,
        answer: &Answer,
        again: impl FnOnce() -> Option<Answer>,
    ) -> Option<ProcessInfo> {
        // Whoever has the socket now is not the one that opened it.
        if answer.now == Now::Replaced {
            return None;
        }
        let processes = || self.processes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(info) = processes().get(&answer.process) {
            return Some(info.clone());
        }
        if answer.now == Now::Exited {
            return None;
        }
        let info = match process_by_pid(answer.process.pid) {
            Ok(info) => info,
            // The other lookup may not read it either.
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                return Some(ProcessInfo::default());
            }
            Err(_) => return None,
        };
        // It can have exited or changed its program while /proc was read.
        if !again().is_some_and(|now| now.process == answer.process && now.now == Now::Same) {
            return None;
        }
        let mut processes = processes();
        if processes.len() >= MAX_PROCESSES {
            processes.clear();
        }
        processes.insert(answer.process, info.clone());
        Some(info)
    }
}

/// Whether a process with this `/proc/<pid>/status` can load and attach the programs.
fn is_privileged(status: &str) -> bool {
    let Some(caps) = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|caps| u64::from_str_radix(caps.trim(), 16).ok())
    else {
        return false;
    };
    let has = |cap: u32| caps >> cap & 1 == 1;
    has(CAP_NET_ADMIN) && (has(CAP_SYS_ADMIN) || has(CAP_BPF) && has(CAP_PERFMON))
}

fn load_programs(kernel: &Kernel) -> Result<(OwnedFd, Vec<OwnedFd>)> {
    let object = Object::parse(&unpack(OBJECT)?)?;
    // Nothing is pinned, so there is no directory for shared maps.
    let prepared = prepare(object, kernel, "/nonexistent".as_ref())?;
    let find = prepared.load("owner_find", sys::PROG_TYPE_SCHED_CLS, 0, 0)?;
    let hooks = HOOKS
        .iter()
        .map(|(name, kind, attach)| prepared.load(name, *kind, *attach, 0))
        .collect::<Result<_>>()?;
    Ok((find, hooks))
}

fn is_local(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || calibox_transport::net::is_local_ip(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_has_every_program() {
        let object = Object::parse(&unpack(OBJECT).unwrap()).unwrap();
        for name in HOOKS.iter().map(|(name, ..)| *name).chain(["owner_find"]) {
            assert!(object.programs.contains_key(name), "{name}");
        }
        assert!(object.maps.contains_key("owners"));
    }

    #[test]
    fn privileges() {
        let status = |caps: &[u32]| {
            let mask = caps.iter().fold(0_u64, |mask, cap| mask | 1 << cap);
            format!("Name:\tx\nCapEff:\t{mask:016x}\nCapBnd:\t000001ffffffffff\n")
        };
        for (caps, expected) in [
            (&[CAP_NET_ADMIN, CAP_BPF, CAP_PERFMON][..], true),
            (&[CAP_NET_ADMIN, CAP_SYS_ADMIN], true),
            (&[CAP_NET_ADMIN, CAP_BPF], false),
            (&[CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN], false),
            (&[], false),
        ] {
            assert_eq!(is_privileged(&status(caps)), expected, "{caps:?}");
        }
    }

    /// Checks what needs no privileges against the running kernel.
    #[test]
    fn programs_fit_this_kernel() {
        let Ok(kernel) = Kernel::read() else { return };
        let mut object = Object::parse(&unpack(OBJECT).unwrap()).unwrap();
        object.relocate_btf(&kernel.btf).unwrap();
    }
}
