use std::{net::SocketAddr, sync::Arc};
#[cfg(target_os = "linux")]
use std::{sync::Mutex, time::Duration};

use anyhow::Result;
#[cfg(target_os = "linux")]
use anyhow::{bail, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use calibox_ss::{Inbound, Proxy, outbound, prepare, validate};
use calibox_transport::{
    Flow, Handler, Stream,
    net::{BbrProfile, CcImpl, TcpCongestion},
    udp::Association,
};
#[cfg(target_os = "linux")]
use calibox_transport::{Origin, Target};
use serde_json::{Value, json};
use tokio::io::{copy, duplex, split};
#[cfg(target_os = "linux")]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

fn key32() -> String {
    STANDARD.encode([0x5Au8; 32])
}

#[test]
fn ss_tcp_congestion_decoding_matches_direct() {
    let pw = key32();
    let parse_proxy = |extra: Value| {
        let mut base = json!({
            "server": "127.0.0.1",
            "port": 8388,
            "cipher": "2022-blake3-aes-256-gcm",
            "password": pw,
        });
        if let Value::Object(map) = extra {
            base.as_object_mut().unwrap().extend(map);
        }
        serde_json::from_value::<Proxy>(base)
    };
    let parse_inbound = |extra: Value| {
        let mut base = json!({
            "cipher": "2022-blake3-aes-256-gcm",
            "password": pw,
        });
        if let Value::Object(map) = extra {
            base.as_object_mut().unwrap().extend(map);
        }
        serde_json::from_value::<Inbound>(base)
    };

    assert!(parse_proxy(json!({})).unwrap().tcp_congestion.is_none());
    assert!(parse_inbound(json!({})).unwrap().tcp_congestion.is_none());

    let sys = json!({ "tcp-congestion": { "algorithm": "system" } });
    assert!(parse_proxy(sys.clone()).unwrap().tcp_congestion.is_none());
    assert!(parse_inbound(sys).unwrap().tcp_congestion.is_none());

    let bbr_cfg = json!({
        "tcp-congestion": {
            "algorithm": "bbr",
            "bbr-profile": "aggressive",
            "bbr-overrides": { "warm-cwnd-cap": 768 }
        }
    });
    for cc in [
        parse_proxy(bbr_cfg.clone()).unwrap().tcp_congestion,
        parse_inbound(bbr_cfg).unwrap().tcp_congestion,
    ] {
        let Some(TcpCongestion::Bbr {
            profile,
            overrides,
            warm_start,
            prefer,
        }) = cc.as_ref().map(|c| &c.algorithm)
        else {
            panic!("expected BBR")
        };
        assert_eq!(*profile, BbrProfile::Aggressive);
        assert_eq!((overrides.mask, overrides.values[15]), (1 << 15, 768));
        assert!(*warm_start);
        assert_eq!(*prefer, CcImpl::Ebpf);
    }

    let brutal_cfg = json!({
        "tcp-congestion": {
            "algorithm": "brutal",
            "brutal-rate": "100 Mbps",
            "brutal-cwnd-gain": 1.5,
            "prefer": "kernel"
        }
    });
    for cc in [
        parse_proxy(brutal_cfg.clone()).unwrap().tcp_congestion,
        parse_inbound(brutal_cfg).unwrap().tcp_congestion,
    ] {
        assert_eq!(
            cc.as_ref().map(|c| &c.algorithm),
            Some(&TcpCongestion::Brutal {
                rate: 12_500_000,
                cwnd_gain: 15,
                prefer: CcImpl::Kernel,
            })
        );
    }

    for bad in [
        json!({ "tcp-congestion": { "algorithm": "brutal" } }),
        json!({ "tcp-congestion": { "brutal-rate": "10 Mbps" } }),
        json!({ "tcp-congestion": { "algorithm": "system", "warm-start": true } }),
        json!({ "tcp-congestion": { "next-bbr-profile": "insane" } }),
        json!({ "tcp-congestion": { "algorithm": "cubic" } }),
        json!({ "tcp-congestion": { "algorithm": "brutal", "brutal-rate": "100 Kbps" } }),
        json!({ "tcp-congestion": { "algorithm": "brutal", "brutal-rate": "10 Mbps", "brutal-cwnd-gain": 9 } }),
        json!({ "tcp-congestion": { "algorithm": "bbr", "ecn": "off", "bbr-overrides": { "ecn-thresh-pct": 50 } } }),
    ] {
        assert!(parse_proxy(bad.clone()).is_err(), "proxy accepted {bad}");
        assert!(
            parse_inbound(bad.clone()).is_err(),
            "inbound accepted {bad}"
        );
    }
}

#[tokio::test]
async fn ss_tcp_congestion_rejects_sip003_and_adtp() -> Result<()> {
    let pw = key32();
    let noop = Arc::new(LoopbackHandler::default());
    let listen: SocketAddr = "127.0.0.1:0".parse()?;

    let sip_in: Inbound = serde_json::from_value(json!({
        "cipher": "2022-blake3-aes-256-gcm",
        "password": pw,
        "tcp-congestion": { "algorithm": "bbr" },
        "transport": {
            "type": "tcp-plug-sip003",
            "config": { "plugin": "/nonexistent/sip003-plugin" }
        }
    }))?;
    let err = validate("ss2022", &sip_in).unwrap_err();
    assert!(
        err.to_string()
            .contains("external SIP003 plugin does not support tcp-congestion"),
        "{err}"
    );
    let err = match prepare(listen, "ss-in".into(), "ss2022", sip_in, noop.clone()).await {
        Ok(_) => panic!("prepare must reject SIP003 with tcp-congestion"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("external SIP003 plugin does not support tcp-congestion"),
        "{err}"
    );

    let sip_out: Proxy = serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": 8388,
        "cipher": "2022-blake3-aes-256-gcm",
        "password": pw,
        "tcp-congestion": { "algorithm": "bbr" },
        "transport": {
            "type": "tcp-plug-sip003",
            "config": { "plugin": "/nonexistent/sip003-plugin" }
        }
    }))?;
    let err = match outbound("ss2022", sip_out) {
        Ok(_) => panic!("outbound must reject SIP003 with tcp-congestion"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("external SIP003 plugin does not support tcp-congestion"),
        "{err}"
    );

    for adtp_type in ["adtp-udp", "adtp-ftcp"] {
        let adtp_in: Inbound = serde_json::from_value(json!({
            "cipher": "2022-blake3-aes-256-gcm",
            "password": pw,
            "tcp-congestion": { "algorithm": "bbr" },
            "transport": { "type": adtp_type }
        }))?;
        let err = validate("ss2022", &adtp_in).unwrap_err();
        assert!(
            err.to_string()
                .contains("ADTP transport does not support tcp-congestion"),
            "{err}"
        );
        let err = match prepare(listen, "ss-in".into(), "ss2022", adtp_in, noop.clone()).await {
            Ok(_) => panic!("prepare must reject {adtp_type} with tcp-congestion"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("ADTP transport does not support tcp-congestion"),
            "{err}"
        );

        let adtp_out: Proxy = serde_json::from_value(json!({
            "server": "127.0.0.1",
            "port": 8388,
            "cipher": "2022-blake3-aes-256-gcm",
            "password": pw,
            "tcp-congestion": { "algorithm": "bbr" },
            "transport": { "type": adtp_type }
        }))?;
        let err = match outbound("ss2022", adtp_out) {
            Ok(_) => panic!("outbound must reject {adtp_type} with tcp-congestion"),
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("ADTP transport does not support tcp-congestion"),
            "{err}"
        );
    }
    Ok(())
}

#[derive(Default)]
struct LoopbackHandler {
    #[cfg(target_os = "linux")]
    ss_addr: Option<SocketAddr>,
    #[cfg(target_os = "linux")]
    observed_tcp: Mutex<Vec<(Option<String>, Option<String>)>>,
    #[cfg(target_os = "linux")]
    observed_uot: Mutex<Vec<(Option<String>, Option<String>)>>,
}

#[async_trait]
impl Handler for LoopbackHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        #[cfg(target_os = "linux")]
        if let Some(ss_addr) = self.ss_addr {
            let pair = linux_pair_congestion(flow.origin.client.source, ss_addr);
            self.observed_tcp.lock().unwrap().push(pair);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = &flow;
        let (client, echo) = duplex(16384);
        let (mut rx, mut tx) = split(echo);
        tokio::spawn(async move {
            let _ = copy(&mut rx, &mut tx).await;
        });
        Ok(Box::new(client))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        #[cfg(target_os = "linux")]
        if let Some(ss_addr) = self.ss_addr
            && flow.target.host == "uot.test"
        {
            let pair = linux_pair_congestion(flow.origin.client.source, ss_addr);
            self.observed_uot.lock().unwrap().push(pair);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = &flow;
        Ok(None)
    }

    async fn exchange(&self, _flow: Flow, mut data: Vec<u8>) -> Result<Vec<u8>> {
        data.reverse();
        Ok(data)
    }
}

#[cfg(target_os = "linux")]
fn socket_congestion(fd: std::os::fd::RawFd) -> Option<String> {
    let mut name = [0u8; 16];
    let mut len = name.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            name.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let end = name.iter().position(|&b| b == 0).unwrap_or(len as usize);
    Some(String::from_utf8_lossy(&name[..end]).into_owned())
}

#[cfg(target_os = "linux")]
fn sockaddr_to_addr(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    if (len as usize) < size_of::<libc::sa_family_t>() {
        return None;
    }
    match i32::from(storage.ss_family) {
        libc::AF_INET if (len as usize) >= size_of::<libc::sockaddr_in>() => {
            let sin: libc::sockaddr_in = unsafe { std::ptr::read(storage as *const _ as *const _) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            Some(SocketAddr::from((ip, u16::from_be(sin.sin_port))))
        }
        libc::AF_INET6 if (len as usize) >= size_of::<libc::sockaddr_in6>() => {
            let sin6: libc::sockaddr_in6 =
                unsafe { std::ptr::read(storage as *const _ as *const _) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::from((ip, u16::from_be(sin6.sin6_port))))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn fd_endpoints(fd: std::os::fd::RawFd) -> Option<(SocketAddr, SocketAddr)> {
    let mut local: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut local_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            fd,
            (&mut local as *mut libc::sockaddr_storage).cast(),
            &mut local_len,
        )
    } != 0
    {
        return None;
    }
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut peer_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd,
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut peer_len,
        )
    } != 0
    {
        return None;
    }
    Some((
        sockaddr_to_addr(&local, local_len)?,
        sockaddr_to_addr(&peer, peer_len)?,
    ))
}

#[cfg(target_os = "linux")]
fn linux_pair_congestion(
    client_addr: SocketAddr,
    server_addr: SocketAddr,
) -> (Option<String>, Option<String>) {
    let (mut out_cc, mut in_cc) = (None, None);
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            let Ok(fd) = entry
                .file_name()
                .to_string_lossy()
                .parse::<std::os::fd::RawFd>()
            else {
                continue;
            };
            let Some((local, peer)) = fd_endpoints(fd) else {
                continue;
            };
            if (local, peer) == (client_addr, server_addr) {
                out_cc = socket_congestion(fd);
            } else if (local, peer) == (server_addr, client_addr) {
                in_cc = socket_congestion(fd);
            }
        }
    }
    (out_cc, in_cc)
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and tcp_bbr"]
async fn ss_tcp_congestion_applies_to_outbound_and_inbound_sockets() -> Result<()> {
    use std::os::fd::AsRawFd;

    let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let probe_addr = probe_listener.local_addr()?;
    let (probe_out, (probe_in, _)) = tokio::try_join!(
        tokio::net::TcpStream::connect(probe_addr),
        probe_listener.accept()
    )?;
    let system_default =
        socket_congestion(probe_out.as_raw_fd()).expect("getsockopt TCP_CONGESTION");

    let out_cc_json = json!({ "algorithm": "bbr", "bbr-profile": "aggressive" });
    let in_cc_json = json!({ "algorithm": "bbr", "bbr-profile": "conservative" });
    let probe_proxy: Proxy = serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": 8388,
        "cipher": "aes-128-gcm",
        "password": "secret",
        "tcp-congestion": out_cc_json
    }))?;
    let probe_inbound: Inbound = serde_json::from_value(json!({
        "cipher": "aes-128-gcm",
        "password": "secret",
        "tcp-congestion": in_cc_json
    }))?;
    let expected_out = probe_proxy
        .tcp_congestion
        .as_ref()
        .and_then(|c| c.apply(&probe_out))
        .expect("bbr on the outbound probe");
    let expected_in = probe_inbound
        .tcp_congestion
        .as_ref()
        .and_then(|c| c.apply(&probe_in))
        .expect("bbr on the inbound probe");
    assert_ne!(expected_out, system_default);
    assert_ne!(expected_in, system_default);
    drop(probe_out);
    drop(probe_in);
    drop(probe_listener);

    let cert = rcgen::generate_simple_self_signed(vec!["ws.example.test".to_owned()])?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let pw = key32();

    let transports = [
        ("tcp", json!({ "type": "tcp" }), json!({ "type": "tcp" })),
        (
            "obfs-http",
            json!({ "type": "tcp-plug-obfs", "config": { "mode": "http" } }),
            json!({ "type": "tcp-plug-obfs", "config": { "mode": "http", "host": "cover.example.test" } }),
        ),
        (
            "obfs-tls",
            json!({ "type": "tcp-plug-obfs", "config": { "mode": "tls" } }),
            json!({ "type": "tcp-plug-obfs", "config": { "mode": "tls", "host": "cover.example.test" } }),
        ),
        (
            "v2ray-ws",
            json!({ "type": "ws-plug-v2ray", "config": { "path": "/ss" } }),
            json!({ "type": "ws-plug-v2ray", "config": { "host": "ws.example.test", "path": "/ss" } }),
        ),
        (
            "v2ray-wss",
            json!({
                "type": "ws-plug-v2ray",
                "config": {
                    "path": "/ss",
                    "tls": true,
                    "certificate": cert_pem,
                    "private-key": key_pem
                }
            }),
            json!({
                "type": "ws-plug-v2ray",
                "config": {
                    "host": "ws.example.test",
                    "path": "/ss",
                    "tls": true,
                    "disable-cert-verify": true
                }
            }),
        ),
    ];

    for configured in [false, true] {
        for (label, in_tr, out_tr) in &transports {
            let mut in_val = json!({
                "cipher": "2022-blake3-aes-256-gcm",
                "password": pw,
                "allow-udp": true,
                "transport": in_tr,
            });
            let mut out_val = json!({
                "server": "127.0.0.1",
                "port": 1,
                "cipher": "2022-blake3-aes-256-gcm",
                "password": pw,
                "allow-udp": true,
                "transport": out_tr,
            });
            if configured {
                in_val["tcp-congestion"] = in_cc_json.clone();
                out_val["tcp-congestion"] = out_cc_json.clone();
            }

            let inbound: Inbound = serde_json::from_value(in_val)?;
            validate("ss2022", &inbound)?;

            let (ss_addr, handler, server) = loop {
                let addr = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
                let h = Arc::new(LoopbackHandler {
                    ss_addr: Some(addr),
                    ..Default::default()
                });
                match prepare(
                    addr,
                    "ss-cc-in".into(),
                    "ss2022",
                    inbound.clone(),
                    h.clone(),
                )
                .await
                {
                    Ok(srv) => break (addr, h, srv),
                    Err(err)
                        if err
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            };

            out_val["port"] = json!(ss_addr.port());
            let proxy: Proxy = serde_json::from_value(out_val.clone())?;
            let client = outbound("ss2022", proxy.with_name("ss-cc-out"))?;

            let mut uot_out_val = out_val;
            uot_out_val["udp-over-tcp"] = json!(true);
            let uot_proxy: Proxy = serde_json::from_value(uot_out_val)?;
            let uot_client = outbound("ss2022", uot_proxy.with_name("ss-cc-uot"))?;

            let flow_origin = Origin::new("test", "127.0.0.1:10000".parse()?);
            let check = async {
                let mut stream = client
                    .connect(Flow::new(
                        Target::new("echo.test", 443),
                        flow_origin.clone(),
                    ))
                    .await?;
                stream.write_all(b"congestion-check").await?;
                stream.flush().await?;
                let mut buf = [0u8; 16];
                stream.read_exact(&mut buf).await?;
                ensure!(&buf == b"congestion-check");

                let uot_reply = uot_client
                    .exchange(
                        Flow::new(Target::new("uot.test", 5353), flow_origin.clone()),
                        b"uot".to_vec(),
                    )
                    .await?;
                ensure!(uot_reply == b"tou");

                if *label == "tcp" {
                    let udp_reply = client
                        .exchange(
                            Flow::new(Target::new("127.0.0.1", 5353), flow_origin),
                            b"udp".to_vec(),
                        )
                        .await?;
                    ensure!(udp_reply == b"pdu");
                }
                Ok::<_, anyhow::Error>(())
            };

            tokio::select! {
                biased;
                res = server => {
                    res?;
                    bail!("unexpected server exit on {label}");
                }
                res = timeout(Duration::from_secs(5), check) => res??,
            }

            let tcp_pairs = handler.observed_tcp.lock().unwrap().clone();
            let uot_pairs = handler.observed_uot.lock().unwrap().clone();
            assert_eq!(tcp_pairs.len(), 1, "{label} configured={configured}");
            assert_eq!(uot_pairs.len(), 1, "{label} uot configured={configured}");

            let want_out = if configured {
                expected_out
            } else {
                system_default.as_str()
            };
            let want_in = if configured {
                expected_in
            } else {
                system_default.as_str()
            };

            for (kind, (got_out, got_in)) in [("tcp", &tcp_pairs[0]), ("uot", &uot_pairs[0])] {
                assert_eq!(
                    got_out.as_deref(),
                    Some(want_out),
                    "{label} {kind} outbound socket configured={configured}"
                );
                assert_eq!(
                    got_in.as_deref(),
                    Some(want_in),
                    "{label} {kind} inbound socket configured={configured}"
                );
            }
        }
    }

    Ok(())
}
