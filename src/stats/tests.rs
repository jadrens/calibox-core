#[cfg(any(target_os = "linux", target_os = "android"))]
use super::wrappers::direct_tcp;
use super::*;
use calibox_transport::{Origin, Target};
use std::collections::HashMap;
use std::{pin::Pin, task::Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

fn decision(name: &str) -> Decision {
    Decision {
        chains: vec![name.into()],
        rule: None,
        process: None,
        path: None,
        uid: None,
        sniff_host: None,
        user_name: None,
        relookup: None,
        seen: Default::default(),
    }
}
fn flow() -> Flow {
    Flow::new(
        Target::new("echo.test", 443),
        Origin::new("local", "127.0.0.1:2345".parse().unwrap()),
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn splice_counts_both_directions_and_cancels_after_half_close() -> std::io::Result<()> {
    use calibox_transport::splice::Pipe;
    use tokio::net::{TcpListener, TcpStream};

    async fn pair() -> std::io::Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (client, (server, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        Ok((client, server))
    }

    let stats = Arc::new(Stats::default());
    let (mut client, incoming) = pair().await?;
    let (outgoing, mut origin) = pair().await?;
    let (mut stream, close) = stats.track(Box::new(outgoing), flow(), decision("DIRECT"));
    let path = direct_tcp(&mut stream).unwrap();
    let relay = close.run_until_cancelled(async {
        tokio::try_join!(
            Pipe::new()?.copy(&incoming, path.socket, |n| path.meter.upload(n)),
            Pipe::new()?.copy(path.socket, &incoming, |n| path.meter.download(n))
        )
    });
    let exchange = async {
        let payload = vec![0x5a; 256 * 1024 + 1];
        let mut received = Vec::new();
        tokio::try_join!(
            async {
                client.write_all(&payload).await?;
                client.shutdown().await
            },
            origin.read_to_end(&mut received)
        )?;
        assert_eq!(received, payload);
        origin.write_all(b"tail").await?;
        let mut tail = [0; 4];
        client.read_exact(&mut tail).await?;
        assert_eq!(&tail, b"tail");
        let snapshot = stats.connections();
        let active = &snapshot["connections"][0];
        assert_eq!(active["upload"], payload.len());
        assert_eq!(active["download"], 4);
        assert!(stats.close(Some(active["id"].as_str().unwrap())));
        Ok::<_, std::io::Error>(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (result, activity) = tokio::join!(relay, exchange);
        activity?;
        assert!(result.is_none());
        Ok::<_, std::io::Error>(())
    })
    .await??;
    drop(stream);
    assert_eq!(stats.connections()["connections"], json!([]));
    let (wrapped, _) = tokio::io::duplex(4);
    let (mut stream, _) = stats.track(Box::new(wrapped), flow(), decision("DIRECT"));
    assert!(direct_tcp(&mut stream).is_none());
    Ok(())
}

#[tokio::test]
async fn partial_writes_failed_writes_and_closed_totals() {
    let stats = Arc::new(Stats::default());
    let (stream, mut peer) = tokio::io::duplex(4);
    let (mut tracked, _) = stats.track(Box::new(stream), flow(), decision("edge"));
    assert_eq!(tracked.write(&[1; 16]).await.unwrap(), 4);
    peer.write_all(&[2; 3]).await.unwrap();
    tracked.read_exact(&mut [0; 3]).await.unwrap();
    drop(peer);
    assert!(tracked.write(&[0]).await.is_err());
    let udp = stats.open(flow(), decision("DIRECT"), "udp");
    udp.upload(5);
    udp.download(8);
    udp.download(2);
    let active = stats.connections();
    assert_eq!(active["connections"][1]["metadata"]["network"], "udp");
    assert_eq!(active["connections"][1]["download"], 10);
    drop(udp);
    drop(tracked);
    let closed = stats.connections();
    assert_eq!(closed["connections"], json!([]));
    assert_eq!(closed["uploadTotal"], 9);
    assert_eq!(closed["downloadTotal"], 13);
    assert_eq!(
        closed["outbounds"]["edge"],
        json!({"upload":4,"download":3})
    );
    assert_eq!(closed["inbounds"], active["inbounds"]);
    assert_eq!(closed["outbounds"], active["outbounds"]);
}

#[test]
fn detailed_stats_aggregates_apps_domains_and_resets_closed() {
    let stats = Arc::new(Stats::default());
    let mut f1 = flow();
    f1.origin.client.inbound = "tun".into();
    f1.target.host = "198.18.0.5".into();
    let d1 = Decision {
        chains: vec!["hk-01".into(), "Proxy".into()],
        rule: None,
        process: Some("com.android.chrome".into()),
        path: None,
        uid: Some(10145),
        sniff_host: Some("Api.GitHub.com.".into()),
        user_name: Some(Arc::from("alice")),
        relookup: None,
        seen: Default::default(),
    };
    let m1 = stats.open_for_flow(
        f1,
        d1,
        "tcp",
        None,
        Some(Arc::from("alice")),
        stats.retired.child_token(),
    );
    m1.upload(120);
    m1.download(480);
    drop(m1);

    let mut f2 = flow();
    f2.origin.client.inbound = "mixed".into();
    f2.target.host = "example.org".into();
    let d2 = Decision {
        chains: vec!["DIRECT".into()],
        rule: None,
        process: None,
        path: None,
        uid: Some(10200),
        sniff_host: None,
        user_name: None,
        relookup: None,
        seen: Default::default(),
    };
    let m2 = stats.open(f2, d2, "udp");
    m2.upload(50);
    m2.download(150);

    let snap = stats.detailed_stats();
    assert_eq!(snap["uploadTotal"], 170);
    assert_eq!(snap["downloadTotal"], 630);
    assert_eq!(snap["activeConnections"], 1);
    assert_eq!(snap["closedConnections"], 1);
    assert_eq!(snap["apps"][0]["key"], "com.android.chrome");
    assert_eq!(snap["apps"][0]["uid"], 10145);
    assert_eq!(snap["apps"][1]["key"], "uid:10200");
    assert_eq!(snap["users"][0]["key"], "alice");
    assert_eq!(snap["users"][0]["upload"], 120);
    assert_eq!(snap["users"][0]["download"], 480);
    assert_eq!(snap["domains"][0]["key"], "api.github.com");
    assert_eq!(snap["domains"][1]["key"], "example.org");

    stats.reset();
    let after_reset = stats.detailed_stats();
    assert_eq!(after_reset["uploadTotal"], 50);
    assert_eq!(after_reset["downloadTotal"], 150);
    assert_eq!(after_reset["closedConnections"], 0);
    assert_eq!(after_reset["activeConnections"], 1);
    drop(m2);
}

#[tokio::test]
async fn disabled_function_pointers_bypass_wrapping_and_user_only_mode_skips_registry() {
    let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
        persist: false,
        history: false,
        users: false,
        connections: false,
        apps: false,
    }));
    let (duplex, _peer) = tokio::io::duplex(64);
    let wrapped = stats.wrap_tcp_for_flow(
        Box::new(duplex),
        flow(),
        decision("edge"),
        false,
        None,
        Some(Arc::from("alice")),
        stats.retired.child_token(),
    );
    // Must remain a raw DuplexStream without Tracked wrapper allocation!
    assert!((wrapped.as_ref() as &dyn std::any::Any).is::<tokio::io::DuplexStream>());
    assert_eq!(stats.dirty_seq(), 0);
    assert_eq!(stats.connections()["connections"], json!([]));

    // Switch dynamically via function-pointer table to user-only + persist
    stats.set_flags(ResolvedStatsConfig {
        persist: true,
        history: false,
        users: true,
        connections: false,
        apps: false,
    });
    let m = stats.open_for_flow(
        flow(),
        decision("edge"),
        "tcp",
        None,
        Some(Arc::from("bob")),
        stats.retired.child_token(),
    );
    // Active connection registry remains empty in user-only mode!
    assert_eq!(stats.connections()["connections"], json!([]));
    m.upload(300);
    m.download(700);
    drop(m);
    let snap = stats.detailed_stats();
    assert_eq!(snap["users"][0]["key"], "bob");
    assert_eq!(snap["users"][0]["upload"], 300);
    assert_eq!(snap["users"][0]["download"], 700);
    assert!(snap["apps"].as_array().unwrap().is_empty());
    assert!(snap["outbounds"].as_array().unwrap().is_empty());
    assert!(stats.dirty_seq() > 0);
}

#[test]
fn sharded_counters_accumulate_exact_totals() {
    let stats = Arc::new(Stats::default());
    let mut expected_up = 0u64;
    let mut expected_down = 0u64;
    let mut meters = Vec::new();
    for i in 1u64..=32 {
        let m = stats.open(flow(), decision("edge"), "tcp");
        let up = i * 17;
        let down = i * 31;
        m.upload(up as usize);
        m.download(down as usize);
        expected_up += up;
        expected_down += down;
        meters.push(m);
    }
    let traffic = stats.traffic();
    assert_eq!(traffic["upTotal"], expected_up);
    assert_eq!(traffic["downTotal"], expected_down);
    let detailed = stats.detailed_stats();
    assert_eq!(detailed["uploadTotal"], expected_up);
    assert_eq!(detailed["downloadTotal"], expected_down);

    // Verify reset redistributes active connections back across shards accurately.
    stats.reset();
    let after_reset = stats.traffic();
    assert_eq!(after_reset["upTotal"], expected_up);
    assert_eq!(after_reset["downTotal"], expected_down);

    drop(meters);
    let closed = stats.traffic();
    assert_eq!(closed["upTotal"], expected_up);
    assert_eq!(closed["downTotal"], expected_down);
}

#[tokio::test]
async fn tracked_batches_and_flushes_on_threshold_pending_flush_and_drop() {
    let stats = Arc::new(Stats::default());
    let (stream, mut peer) = tokio::io::duplex(256 * 1024);
    let (mut tracked, _) = stats.track(Box::new(stream), flow(), decision("edge"));

    // 1. Small write stays batched until poll_flush.
    tracked.write_all(&[1u8; 1024]).await.unwrap();
    assert_eq!(stats.traffic()["upTotal"], 0);
    tracked.flush().await.unwrap();
    let mut expected_up = 1024u64;
    assert_eq!(stats.traffic()["upTotal"], expected_up);

    // 2. Write reaching TCP_FLUSH_BYTES flushes immediately.
    let big = vec![2u8; TCP_FLUSH_BYTES as usize];
    tracked.write_all(&big).await.unwrap();
    expected_up += TCP_FLUSH_BYTES;
    assert_eq!(stats.traffic()["upTotal"], expected_up);

    // 3. Repeated small writes flush on TCP_FLUSH_OPS.
    for _ in 0..(TCP_FLUSH_OPS - 1) {
        assert_eq!(tracked.write(&[3u8; 1]).await.unwrap(), 1);
        assert_eq!(stats.traffic()["upTotal"], expected_up);
    }
    assert_eq!(tracked.write(&[3u8; 1]).await.unwrap(), 1);
    expected_up += TCP_FLUSH_OPS as u64;
    assert_eq!(stats.traffic()["upTotal"], expected_up);

    // 4. Small read stays batched until Poll::Pending.
    peer.write_all(&[4u8; 512]).await.unwrap();
    tracked.read_exact(&mut [0u8; 512]).await.unwrap();
    assert_eq!(stats.traffic()["downTotal"], 0);
    std::future::poll_fn(|cx| {
        let mut b = [0u8; 16];
        let mut rb = ReadBuf::new(&mut b);
        assert!(Pin::new(&mut tracked).poll_read(cx, &mut rb).is_pending());
        Poll::Ready(())
    })
    .await;
    let mut expected_down = 512u64;
    assert_eq!(stats.traffic()["downTotal"], expected_down);

    // 5. Pending upload and download flush on Drop.
    tracked.write_all(&[5u8; 100]).await.unwrap();
    peer.write_all(&[6u8; 200]).await.unwrap();
    tracked.read_exact(&mut [0u8; 200]).await.unwrap();
    assert_eq!(stats.traffic()["upTotal"], expected_up);
    assert_eq!(stats.traffic()["downTotal"], expected_down);
    drop(tracked);
    expected_up += 100;
    expected_down += 200;
    assert_eq!(stats.traffic()["upTotal"], expected_up);
    assert_eq!(stats.traffic()["downTotal"], expected_down);
    let closed = stats.connections();
    assert_eq!(closed["uploadTotal"], expected_up);
    assert_eq!(closed["downloadTotal"], expected_down);
}

#[test]
fn dirty_seq_coalesces_until_cleared() {
    let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
        persist: true,
        history: false,
        users: true,
        connections: true,
        apps: false,
    }));
    assert_eq!(stats.dirty_seq(), 0);

    let m1 = stats.open_for_flow(
        flow(),
        decision("edge"),
        "tcp",
        None,
        Some(Arc::from("alice")),
        stats.retired.child_token(),
    );
    m1.upload(100);
    assert_eq!(stats.dirty_seq(), 1);
    m1.download(200);
    m1.upload(50);
    assert_eq!(stats.dirty_seq(), 1);

    stats.clear_dirty_flag();
    assert_eq!(stats.dirty_seq(), 1);

    m1.upload(25);
    assert_eq!(stats.dirty_seq(), 2);
    m1.download(25);
    drop(m1);
    assert_eq!(stats.dirty_seq(), 2);

    stats.clear_dirty_flag();
    let m2 = stats.open_for_flow(
        flow(),
        decision("edge"),
        "udp",
        None,
        Some(Arc::from("bob")),
        stats.retired.child_token(),
    );
    drop(m2);
    assert_eq!(stats.dirty_seq(), 3);

    // reset() and set_flags() always advance dirty_seq even when already dirty.
    stats.reset();
    assert_eq!(stats.dirty_seq(), 4);
    stats.set_flags(ResolvedStatsConfig {
        persist: true,
        history: false,
        users: true,
        connections: true,
        apps: false,
    });
    assert_eq!(stats.dirty_seq(), 5);
}

#[test]
fn reset_drops_prereset_user_only_session_bytes() {
    let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
        persist: false,
        history: false,
        users: true,
        connections: false,
        apps: false,
    }));
    let m = stats.open_for_flow(
        flow(),
        decision("edge"),
        "tcp",
        None,
        Some(Arc::from("alice")),
        stats.retired.child_token(),
    );
    m.upload(10_000);
    m.download(20_000);

    stats.reset();
    assert_eq!(stats.traffic()["upTotal"], 0);
    assert_eq!(stats.traffic()["downTotal"], 0);

    // Only upload after reset; pre-reset upload and untouched download must not resurrect.
    m.upload(123);
    drop(m);

    let snap = stats.detailed_stats();
    assert_eq!(snap["uploadTotal"], 123);
    assert_eq!(snap["downloadTotal"], 0);
    assert_eq!(snap["users"][0]["key"], "alice");
    assert_eq!(snap["users"][0]["upload"], 123);
    assert_eq!(snap["users"][0]["download"], 0);

    // A session with zero post-reset traffic must not resurrect a user bucket on drop.
    let m2 = stats.open_for_flow(
        flow(),
        decision("edge"),
        "udp",
        None,
        Some(Arc::from("bob")),
        stats.retired.child_token(),
    );
    m2.upload(5_000);
    m2.download(8_000);
    stats.reset();
    drop(m2);

    let after_second_reset = stats.detailed_stats();
    assert_eq!(after_second_reset["uploadTotal"], 0);
    assert_eq!(after_second_reset["downloadTotal"], 0);
    assert!(after_second_reset["users"].as_array().unwrap().is_empty());
}

#[test]
fn totals_remain_accurate_when_connections_disabled_after_traffic() {
    let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
        persist: false,
        history: false,
        users: false,
        connections: true,
        apps: true,
    }));
    let m1 = stats.open(flow(), decision("edge"), "tcp");
    m1.upload(100);
    m1.download(200);
    drop(m1);

    let before = stats.detailed_stats();
    assert_eq!(before["uploadTotal"], 100);
    assert_eq!(before["downloadTotal"], 200);

    stats.set_flags(ResolvedStatsConfig {
        persist: false,
        history: false,
        users: false,
        connections: false,
        apps: true,
    });
    let m2 = stats.open(flow(), decision("edge"), "tcp");
    m2.upload(50);
    m2.download(75);
    drop(m2);

    let detailed = stats.detailed_stats_with_accounts(None);
    assert_eq!(detailed["uploadTotal"], 150);
    assert_eq!(detailed["downloadTotal"], 275);

    let conns = stats.connections();
    assert_eq!(conns["uploadTotal"], 150);
    assert_eq!(conns["downloadTotal"], 275);
}

#[tokio::test]
async fn custom_stats_tuning_overrides_batch_thresholds_and_bucket_cap() {
    let tuning = StatsTuning {
        tcp_flush_bytes: 16,
        tcp_flush_ops: 2,
        udp_flush_bytes: 12,
        udp_flush_ops: 3,
        max_buckets: 2,
    };
    let stats = Arc::new(Stats::with_config_and_tuning(
        ResolvedStatsConfig::default(),
        tuning,
    ));
    assert_eq!(stats.tuning(), tuning);

    // Verify custom TCP op threshold (2 writes) and byte threshold (16 bytes).
    let (stream, _peer) = tokio::io::duplex(4096);
    let (mut tracked, _) = stats.track(Box::new(stream), flow(), decision("edge"));
    assert_eq!(tracked.write(&[1u8; 8]).await.unwrap(), 8);
    assert_eq!(stats.traffic()["upTotal"], 0);
    assert_eq!(tracked.write(&[1u8; 1]).await.unwrap(), 1);
    assert_eq!(stats.traffic()["upTotal"], 9);
    assert_eq!(tracked.write(&[2u8; 16]).await.unwrap(), 16);
    assert_eq!(stats.traffic()["upTotal"], 25);
    drop(tracked);

    // Verify custom max_buckets == 2 keeps echo.test + a.test and collapses b/c/d into "(other)".
    for host in ["a.test", "b.test", "c.test", "d.test"] {
        let mut f = flow();
        f.target.host = host.into();
        let m = stats.open(f, decision("edge"), "tcp");
        m.upload(10);
        drop(m);
    }
    let detailed = stats.detailed_stats();
    let domains = detailed["domains"].as_array().unwrap();
    assert_eq!(domains.len(), 3);
    let other = domains
        .iter()
        .find(|entry| entry["key"] == "(other)")
        .expect("excess domains should collapse into (other)");
    assert_eq!(other["upload"], 30);
    assert_eq!(other["connections"], 3);
}

#[test]
fn m7_reset_isolates_prereset_bytes_when_connections_false_and_apps_true() {
    let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
        persist: false,
        history: false,
        users: true,
        connections: false,
        apps: true,
    }));

    let d1 = Decision {
        chains: vec!["edge".into()],
        rule: None,
        process: Some("app-alpha".into()),
        path: None,
        uid: Some(1001),
        sniff_host: None,
        user_name: Some(Arc::from("alice")),
        relookup: None,
        seen: Default::default(),
    };
    let m1 = stats.open_for_flow(
        flow(),
        d1,
        "tcp",
        None,
        Some(Arc::from("alice")),
        stats.retired.child_token(),
    );
    m1.upload(10_000);
    m1.download(20_000);

    stats.reset();
    assert_eq!(stats.traffic()["upTotal"], 0);
    assert_eq!(stats.traffic()["downTotal"], 0);

    // Post-reset upload only; pre-reset upload and untouched download must NOT leak on drop.
    m1.upload(77);
    drop(m1);

    let snap = stats.detailed_stats();
    assert_eq!(snap["uploadTotal"], 77);
    assert_eq!(snap["downloadTotal"], 0);
    assert_eq!(snap["apps"][0]["key"], "app-alpha");
    assert_eq!(snap["apps"][0]["upload"], 77);
    assert_eq!(snap["apps"][0]["download"], 0);
    assert_eq!(snap["users"][0]["key"], "alice");
    assert_eq!(snap["users"][0]["upload"], 77);
    assert_eq!(snap["users"][0]["download"], 0);

    // Zero post-reset traffic must not resurrect app/user buckets on drop.
    let d2 = Decision {
        chains: vec!["edge".into()],
        rule: None,
        process: Some("app-beta".into()),
        path: None,
        uid: Some(1002),
        sniff_host: None,
        user_name: Some(Arc::from("bob")),
        relookup: None,
        seen: Default::default(),
    };
    let m2 = stats.open_for_flow(
        flow(),
        d2,
        "udp",
        None,
        Some(Arc::from("bob")),
        stats.retired.child_token(),
    );
    m2.upload(4_000);
    m2.download(5_000);
    stats.reset();
    drop(m2);

    let snap2 = stats.detailed_stats();
    assert_eq!(snap2["uploadTotal"], 0);
    assert_eq!(snap2["downloadTotal"], 0);
    assert!(snap2["apps"].as_array().unwrap().is_empty());
    assert!(snap2["users"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn m7_tracked_flushes_slow_stream_after_500ms_and_zero_write() {
    let stats = Arc::new(Stats::default());
    let (stream, mut peer) = tokio::io::duplex(256 * 1024);
    let (mut tracked, _) = stats.track(Box::new(stream), flow(), decision("edge"));

    // Small write stays buffered initially, then flushes on a subsequent write after 500ms.
    assert_eq!(tracked.write(&[1u8; 10]).await.unwrap(), 10);
    assert_eq!(stats.traffic()["upTotal"], 0);
    tokio::time::sleep(Duration::from_millis(520)).await;
    assert_eq!(tracked.write(&[2u8; 10]).await.unwrap(), 10);
    assert_eq!(stats.traffic()["upTotal"], 20);

    // Zero-length write flushes pending_up immediately.
    assert_eq!(tracked.write(&[3u8; 7]).await.unwrap(), 7);
    assert_eq!(stats.traffic()["upTotal"], 20);
    assert_eq!(tracked.write(&[]).await.unwrap(), 0);
    assert_eq!(stats.traffic()["upTotal"], 27);

    // Slow read without hitting Poll::Pending flushes after 500ms.
    peer.write_all(&[4u8; 12]).await.unwrap();
    let mut buf = [0u8; 6];
    tracked.read_exact(&mut buf).await.unwrap();
    assert_eq!(stats.traffic()["downTotal"], 0);
    tokio::time::sleep(Duration::from_millis(520)).await;
    tracked.read_exact(&mut buf).await.unwrap();
    assert_eq!(stats.traffic()["downTotal"], 12);
}

#[test]
fn history_counts_traffic_when_it_happens_and_connections_once() {
    let flags = ResolvedStatsConfig {
        history: true,
        ..Default::default()
    };
    let stats = Arc::new(Stats::with_config(flags));
    let take = |stats: &Stats| {
        stats.take_history().map(|b| {
            let total = b.total();
            let outbounds: u64 = b
                .entries()
                .filter(|(dimension, ..)| *dimension == 1)
                .map(|(.., a)| a.upload + a.download)
                .sum();
            assert_eq!(outbounds, total.upload + total.download);
            (total.upload, total.download, total.connections)
        })
    };
    assert_eq!(take(&stats), None);

    let m = stats.open(flow(), decision("edge"), "tcp");
    m.upload(10);
    m.download(100);
    assert_eq!(take(&stats), Some((10, 100, 1)));
    assert_eq!(take(&stats), None, "no traffic, no row");
    m.download(5);
    assert_eq!(take(&stats), Some((0, 5, 0)));

    m.upload(7);
    stats.reset();
    drop(m);
    let batch = stats.take_history().unwrap();
    assert_eq!(batch.total().upload, 7, "a reset keeps the history");
    stats.restore_history(batch);
    assert_eq!(take(&stats), Some((7, 0, 0)), "a failed write is retried");

    stats.set_flags(ResolvedStatsConfig {
        history: false,
        ..flags
    });
    let m = stats.open(flow(), decision("edge"), "tcp");
    m.upload(1_000);
    assert_eq!(take(&stats), None);
    stats.set_flags(flags);
    m.upload(1);
    assert_eq!(take(&stats), Some((1, 0, 0)), "earlier traffic stays out");
}

#[test]
fn runtime_scope_leaves_out_stored_totals() {
    let stats = Arc::new(Stats::default());
    let m = stats.open(flow(), decision("edge"), "tcp");
    m.upload(100);
    drop(m);
    let stored = stats.persisted_snapshot(&HashMap::new());

    let next = Arc::new(Stats::default());
    next.merge_persisted(&stored);
    next.set_stored(Some(Arc::new(stored)));
    let runtime = |s: &Stats| s.detailed_stats_since(None, s.stored().as_deref());
    assert_eq!(runtime(&next)["uploadTotal"], 0);
    assert!(runtime(&next)["outbounds"].as_array().unwrap().is_empty());

    let m = next.open(flow(), decision("edge"), "tcp");
    m.upload(30);
    assert_eq!(runtime(&next)["uploadTotal"], 30);
    assert_eq!(runtime(&next)["outbounds"][0]["connections"], 1);
    assert_eq!(next.detailed_stats()["uploadTotal"], 130);
    next.reset();
    assert_eq!(
        runtime(&next)["uploadTotal"],
        next.detailed_stats()["uploadTotal"]
    );
}

#[test]
fn connections_show_all_that_was_looked_up() {
    let stats = Arc::new(Stats::default());
    let mut route = decision("DIRECT");
    route.seen = Seen {
        gid: Some(100),
        mark: Some(7),
        protocol: Some("tls"),
        ip: Some("192.0.2.9".parse().unwrap()),
        asn: Some(64500),
        as_name: Some("Example Net".into()),
    };
    let mut flow = flow();
    flow.target.host = "example.org".into();
    let _meter = stats.open(flow, route, "tcp");
    let snapshot = stats.connections();
    let metadata = &snapshot["connections"][0]["metadata"];
    assert_eq!(metadata["host"], "example.org");
    assert_eq!(metadata["destinationIP"], "192.0.2.9");
    assert_eq!(metadata["protocol"], "tls");
    assert_eq!(
        (&metadata["gid"], &metadata["mark"]),
        (&json!(100), &json!(7))
    );
    assert_eq!(
        (&metadata["asn"], &metadata["asName"]),
        (&json!(64500), &json!("Example Net"))
    );
}
