#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;

use calibox_linux::{Guard, process, system_proxy};

#[test]
fn platform_contract_v1() {
    let _: fn(SocketAddr, &str) -> Option<PathBuf> = process;
    let _: fn(&str, SocketAddr) -> anyhow::Result<Guard> = system_proxy;
}

#[test]
fn wildcard_udp_requires_a_local_client() {
    let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let bound = udp.local_addr().unwrap();
    let remote = SocketAddr::from(([192, 0, 2, 1], bound.port()));
    assert_eq!(process(remote, "udp"), None);
    assert_eq!(process(bound, "udp"), None);
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, bound.port()));
    assert_eq!(
        process(local, "udp"),
        Some(std::env::current_exe().unwrap())
    );
}
