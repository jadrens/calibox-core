use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::bail;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::response::{AnswerCache, MessageCache};

fn make_query(id: u16, name: &str) -> Message {
    let mut m = Message::new();
    m.set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    m
}

fn make_a_response(id: u16, name: &str, ttl: u32, ip: Ipv4Addr) -> Message {
    let mut r = Message::new();
    r.set_id(id)
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError)
        .add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A))
        .add_answer(Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            ttl,
            RData::A(A(ip)),
        ));
    r
}

#[test]
fn answer_cache_normalizes_keys_and_ignores_empty_answers() {
    let cache = AnswerCache::default();
    let ips = vec![
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];

    cache.insert("empty.example", Vec::new());
    assert!(cache.get("empty.example").is_none());

    cache.insert("Example.COM.", ips.clone());
    assert_eq!(cache.get("example.com"), Some(ips.clone()));
    assert_eq!(cache.get("  EXAMPLE.com. "), Some(ips));

    cache.flush();
    assert!(cache.get("example.com").is_none());
}

#[test]
fn answer_cache_enforces_ttl_and_capacity() {
    let cache = AnswerCache::with_config(Duration::from_millis(30), 2);
    let ip1 = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
    let ip2 = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))];
    let ip3 = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))];

    cache.insert("a.example", ip1);
    cache.insert("b.example", ip2.clone());
    cache.insert("c.example", ip3.clone());

    assert!(cache.get("a.example").is_none());
    assert_eq!(cache.get("b.example"), Some(ip2));
    assert_eq!(cache.get("c.example"), Some(ip3));

    std::thread::sleep(Duration::from_millis(45));
    assert!(cache.get("b.example").is_none());
    assert!(cache.get("c.example").is_none());
}

#[test]
fn answer_cache_flush_blocks_stale_in_flight_insert() {
    let cache = AnswerCache::default();
    let gen_before_flush = cache.generation();
    cache.flush();

    let wrote = cache.insert_for_generation(
        "stale.example",
        vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
        gen_before_flush,
    );
    assert!(!wrote);
    assert!(cache.get("stale.example").is_none());

    let gen_after_flush = cache.generation();
    let fresh = vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))];
    assert!(cache.insert_for_generation("fresh.example", fresh.clone(), gen_after_flush));
    assert_eq!(cache.get("fresh.example"), Some(fresh));
}

#[tokio::test]
async fn answer_cache_lookup_or_resolve_handles_flush_without_holding_lock() {
    let cache = Arc::new(AnswerCache::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());

    let cache_bg = Arc::clone(&cache);
    let calls_bg = Arc::clone(&calls);
    let started_bg = Arc::clone(&started);
    let release_bg = Arc::clone(&release);

    let handle = tokio::spawn(async move {
        cache_bg
            .lookup_or_resolve::<_, _, anyhow::Error>("race.example.", || async move {
                calls_bg.fetch_add(1, Ordering::SeqCst);
                started_bg.notify_one();
                release_bg.notified().await;
                Ok((
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                    Duration::from_secs(5),
                ))
            })
            .await
    });

    started.notified().await;
    // Flush must not deadlock while the resolver future is in flight, and
    // must prevent the stale in-flight answer from populating the cache.
    cache.flush();
    release.notify_one();

    let resolved = handle.await.unwrap().unwrap();
    assert_eq!(resolved, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
    assert!(cache.get("race.example").is_none());

    // Errors and empty responses must not be cached.
    let err_res = cache
        .lookup_or_resolve::<_, _, anyhow::Error>("race.example", || async {
            calls.fetch_add(1, Ordering::SeqCst);
            bail!("upstream failed")
        })
        .await;
    assert!(err_res.is_err());
    assert!(cache.get("race.example").is_none());

    let empty_res = cache
        .lookup_or_resolve::<_, _, anyhow::Error>("race.example", || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok((Vec::new(), Duration::from_secs(5)))
        })
        .await
        .unwrap();
    assert!(empty_res.is_empty());
    assert!(cache.get("race.example").is_none());

    // Subsequent positive resolution populates cache and hits without re-resolving.
    let fresh = cache
        .lookup_or_resolve::<_, _, anyhow::Error>("race.example", || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))],
                Duration::from_secs(5),
            ))
        })
        .await
        .unwrap();
    assert_eq!(fresh, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]);
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    let cached = cache
        .lookup_or_resolve::<_, _, anyhow::Error>("RACE.EXAMPLE.", || async {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))],
                Duration::from_secs(5),
            ))
        })
        .await
        .unwrap();
    assert_eq!(cached, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn answer_cache_singleflight_deduplicates_concurrent_misses() {
    let cache = Arc::new(AnswerCache::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());

    let mut handles = Vec::new();
    for i in 0..16 {
        let cache = Arc::clone(&cache);
        let calls = Arc::clone(&calls);
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        handles.push(tokio::spawn(async move {
            cache
                .lookup_or_resolve::<_, _, anyhow::Error>("SingleFlight.Example.", || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    release.notified().await;
                    Ok((
                        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))],
                        Duration::from_secs(30),
                    ))
                })
                .await
                .unwrap_or_else(|e| panic!("task {i} failed: {e}"))
        }));
    }

    started.notified().await;
    // Give follower tasks a moment to attach to the in-flight entry.
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();

    for h in handles {
        let ips = h.await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))]);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn message_cache_caches_responses_rewrites_id_and_skips_errors() {
    let cache = MessageCache::default();
    let calls = Arc::new(AtomicUsize::new(0));

    let req1 = make_query(1001, "cached.example.");
    let calls_ref = Arc::clone(&calls);
    let resp1 = cache
        .lookup_or_exchange(&req1, None, || async move {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            Ok(make_a_response(
                1001,
                "cached.example.",
                60,
                Ipv4Addr::new(198, 51, 100, 7),
            ))
        })
        .await
        .unwrap();
    assert_eq!(resp1.id(), 1001);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Second request with a different transaction ID hits cache and rewrites ID.
    let req2 = make_query(2002, "CACHED.EXAMPLE.");
    let calls_ref = Arc::clone(&calls);
    let resp2 = cache
        .lookup_or_exchange(&req2, None, || async move {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            bail!("should not hit upstream")
        })
        .await
        .unwrap();
    assert_eq!(resp2.id(), 2002);
    assert_eq!(resp2.answers().len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Flush invalidates cached entries.
    cache.flush();
    let req3 = make_query(3003, "cached.example.");
    let calls_ref = Arc::clone(&calls);
    let resp3 = cache
        .lookup_or_exchange(&req3, None, || async move {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            let mut r = Message::new();
            r.set_id(3003)
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::ServFail)
                .add_query(Query::query(
                    Name::from_ascii("cached.example.").unwrap(),
                    RecordType::A,
                ));
            Ok(r)
        })
        .await
        .unwrap();
    assert_eq!(resp3.response_code(), ResponseCode::ServFail);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // ServFail must not be cached.
    let req4 = make_query(4004, "cached.example.");
    let calls_ref = Arc::clone(&calls);
    let resp4 = cache
        .lookup_or_exchange(&req4, None, || async move {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            let mut r = Message::new();
            r.set_id(4004)
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NoError)
                .add_query(Query::query(
                    Name::from_ascii("cached.example.").unwrap(),
                    RecordType::A,
                ));
            Ok(r)
        })
        .await
        .unwrap();
    assert_eq!(resp4.id(), 4004);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn answer_cache_dynamic_grow_shrink_and_zero_cap() {
    // Zero capacity skips caching while preserving singleflight deduplication.
    let zero = Arc::new(AnswerCache::with_perf(Duration::from_secs(30), 0, 0, true));
    assert_eq!(zero.stats(), (0, 0, 0, 0));
    zero.insert("zero.example", vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert!(zero.get("zero.example").is_none());
    assert!(!zero.maintain(Duration::from_secs(1)));

    let seq_calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..2 {
        let calls = Arc::clone(&seq_calls);
        zero.lookup_or_resolve::<_, _, anyhow::Error>("zero.example", || async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                Duration::from_secs(30),
            ))
        })
        .await
        .unwrap();
    }
    assert_eq!(seq_calls.load(Ordering::SeqCst), 2);
    assert_eq!(zero.stats().0, 0);

    let sf_calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let cache = Arc::clone(&zero);
        let calls = Arc::clone(&sf_calls);
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        handles.push(tokio::spawn(async move {
            cache
                .lookup_or_resolve::<_, _, anyhow::Error>("zero-sf.example", || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    release.notified().await;
                    Ok((
                        vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))],
                        Duration::from_secs(30),
                    ))
                })
                .await
                .unwrap()
        }));
    }
    started.notified().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();
    for h in handles {
        assert_eq!(
            h.await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))]
        );
    }
    assert_eq!(sf_calls.load(Ordering::SeqCst), 1);

    // Dynamic scaling grows on healthy reuse and shrinks on idle/flood/flush.
    let dyn_cache = AnswerCache::with_perf(Duration::from_secs(30), 2, 8, true);
    assert_eq!(dyn_cache.stats(), (0, 2, 0, 0));
    for i in 0..2u8 {
        let name = format!("hot-{i}.example");
        dyn_cache
            .lookup_or_resolve::<_, _, anyhow::Error>(&name, || async move {
                Ok((
                    vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, i + 1))],
                    Duration::from_secs(30),
                ))
            })
            .await
            .unwrap();
    }
    assert_eq!(dyn_cache.stats().0, 2);
    assert_eq!(dyn_cache.stats().1, 2);
    // Generate healthy hits before pushing past current_cap.
    assert!(dyn_cache.get("hot-0.example").is_some());
    assert!(dyn_cache.get("hot-1.example").is_some());
    dyn_cache
        .lookup_or_resolve::<_, _, anyhow::Error>("hot-2.example", || async {
            Ok((
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))],
                Duration::from_secs(30),
            ))
        })
        .await
        .unwrap();
    let (len, cap, hits, _) = dyn_cache.stats();
    assert_eq!(len, 3);
    assert_eq!(cap, 4);
    assert_eq!(hits, 2);

    // Flush resets capacity back to min_entries.
    dyn_cache.flush();
    assert_eq!(dyn_cache.stats(), (0, 2, 0, 0));

    // Random one-shot miss flood must not grow to max and maintain shrinks back to floor.
    let flood_cache = AnswerCache::with_perf(Duration::from_secs(30), 2, 64, true);
    for i in 0..70u32 {
        let name = format!("miss-{i}.example");
        flood_cache
            .lookup_or_resolve::<_, _, anyhow::Error>(&name, || async move {
                Ok((
                    vec![IpAddr::V4(Ipv4Addr::new(
                        10,
                        1,
                        (i / 256) as u8,
                        (i % 256) as u8,
                    ))],
                    Duration::from_secs(30),
                ))
            })
            .await
            .unwrap();
    }
    let (_, cap_before_maintain, hits, misses) = flood_cache.stats();
    assert_eq!(hits, 0);
    assert_eq!(misses, 70);
    assert!(
        cap_before_maintain < 64,
        "cap must not grow to max under miss flood: {cap_before_maintain}"
    );
    assert!(flood_cache.maintain(Duration::from_secs(60)));
    let (len_after, cap_after, _, _) = flood_cache.stats();
    assert!(cap_after < cap_before_maintain);
    assert!(len_after <= cap_after);

    // Idle timeout evicts entries and halves capacity down toward min_entries.
    // A 4-entry map has tiny backing capacity (<= 8), so shrink_to_fit() is not
    // triggered and maintain() returns false (L1).
    let idle_cache = AnswerCache::with_perf(Duration::from_secs(30), 2, 8, true);
    for i in 0..4u8 {
        idle_cache.insert(
            &format!("idle-{i}.example"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, i + 1))],
        );
    }
    assert_eq!(idle_cache.stats().1, 4);
    std::thread::sleep(Duration::from_millis(25));
    assert!(!idle_cache.maintain(Duration::from_millis(10)));
    assert_eq!(idle_cache.stats().0, 0);
    assert_eq!(idle_cache.stats().1, 2);
}

#[tokio::test]
async fn message_cache_dynamic_grow_shrink_and_zero_cap() {
    // Zero capacity skips caching while preserving singleflight deduplication.
    let zero = Arc::new(MessageCache::with_perf(0, 0, true));
    assert_eq!(zero.stats(), (0, 0, 0, 0));
    assert!(!zero.maintain(Duration::from_secs(1)));
    let seq_calls = Arc::new(AtomicUsize::new(0));
    for id in [1u16, 2u16] {
        let req = make_query(id, "zero.example.");
        let calls = Arc::clone(&seq_calls);
        let resp = zero
            .lookup_or_exchange(&req, None, || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(make_a_response(
                    id,
                    "zero.example.",
                    60,
                    Ipv4Addr::new(1, 1, 1, 1),
                ))
            })
            .await
            .unwrap();
        assert_eq!(resp.id(), id);
    }
    assert_eq!(seq_calls.load(Ordering::SeqCst), 2);
    assert_eq!(zero.stats().0, 0);

    let sf_calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let mut handles = Vec::new();
    for id in 10u16..18u16 {
        let cache = Arc::clone(&zero);
        let calls = Arc::clone(&sf_calls);
        let started = Arc::clone(&started);
        let release = Arc::clone(&release);
        let req = make_query(id, "zero-sf.example.");
        handles.push(tokio::spawn(async move {
            cache
                .lookup_or_exchange(&req, None, || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    release.notified().await;
                    Ok(make_a_response(
                        id,
                        "zero-sf.example.",
                        60,
                        Ipv4Addr::new(1, 0, 0, 1),
                    ))
                })
                .await
                .unwrap()
        }));
    }
    started.notified().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();
    for h in handles {
        assert_eq!(h.await.unwrap().answers().len(), 1);
    }
    assert_eq!(sf_calls.load(Ordering::SeqCst), 1);

    // Dynamic scaling grows on healthy reuse and shrinks on idle/flood/flush.
    let dyn_cache = MessageCache::with_perf(2, 8, true);
    assert_eq!(dyn_cache.stats(), (0, 2, 0, 0));
    for i in 0..2u8 {
        let name = format!("hot-{i}.example.");
        let req = make_query(u16::from(i) + 1, &name);
        let name_owned = name.clone();
        dyn_cache
            .lookup_or_exchange(&req, None, || async move {
                Ok(make_a_response(
                    u16::from(i) + 1,
                    &name_owned,
                    60,
                    Ipv4Addr::new(198, 51, 100, i + 1),
                ))
            })
            .await
            .unwrap();
    }
    for i in 0..2u8 {
        let name = format!("hot-{i}.example.");
        let req = make_query(u16::from(i) + 100, &name);
        let resp = dyn_cache
            .lookup_or_exchange(&req, None, || async { bail!("expected cache hit") })
            .await
            .unwrap();
        assert_eq!(resp.id(), u16::from(i) + 100);
    }
    let req3 = make_query(3, "hot-2.example.");
    dyn_cache
        .lookup_or_exchange(&req3, None, || async {
            Ok(make_a_response(
                3,
                "hot-2.example.",
                60,
                Ipv4Addr::new(198, 51, 100, 3),
            ))
        })
        .await
        .unwrap();
    let (len, cap, hits, _) = dyn_cache.stats();
    assert_eq!(len, 3);
    assert_eq!(cap, 4);
    assert_eq!(hits, 2);

    // Idle timeout evicts entries and halves capacity back to min_entries.
    // A 3-entry map has tiny backing capacity (<= 8), so shrink_to_fit() is not
    // triggered and maintain() returns false (L1).
    std::thread::sleep(Duration::from_millis(25));
    assert!(!dyn_cache.maintain(Duration::from_millis(10)));
    assert_eq!(dyn_cache.stats().0, 0);
    assert_eq!(dyn_cache.stats().1, 2);

    // Random one-shot miss flood must not grow to max and maintain shrinks back to floor.
    let flood_cache = MessageCache::with_perf(2, 64, true);
    for i in 0..70u32 {
        let name = format!("miss-{i}.example.");
        let req = make_query((i + 1) as u16, &name);
        let name_owned = name.clone();
        flood_cache
            .lookup_or_exchange(&req, None, || async move {
                Ok(make_a_response(
                    (i + 1) as u16,
                    &name_owned,
                    60,
                    Ipv4Addr::new(203, 0, (i / 256) as u8, (i % 256) as u8),
                ))
            })
            .await
            .unwrap();
    }
    let (_, cap_before_maintain, hits, misses) = flood_cache.stats();
    assert_eq!(hits, 0);
    assert_eq!(misses, 70);
    assert!(
        cap_before_maintain < 64,
        "cap must not grow to max under miss flood: {cap_before_maintain}"
    );
    assert!(flood_cache.maintain(Duration::from_secs(60)));
    let (len_after, cap_after, _, _) = flood_cache.stats();
    assert!(cap_after < cap_before_maintain);
    assert!(len_after <= cap_after);

    // Flush clears entries and resets capacity to min_entries.
    flood_cache.flush();
    assert_eq!(flood_cache.stats(), (0, 2, 0, 0));
}

#[tokio::test]
async fn answer_cache_h8_65536_to_32768_shrink_is_fast_and_keeps_hot_short_ttl() {
    let cache = AnswerCache::with_perf(Duration::from_secs(3600), 32_768, 65_536, true);
    // Insert a short-TTL CDN record FIRST (oldest insertion and shortest TTL).
    let hot_ip = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))];
    let hot_res = cache
        .lookup_or_resolve::<_, _, anyhow::Error>("hot-cdn.example", || async {
            Ok((hot_ip.clone(), Duration::from_secs(10)))
        })
        .await
        .unwrap();
    assert_eq!(hot_res, hot_ip);

    // Fill the remaining 65,535 entries with long-TTL cold records (3600s via insert).
    for i in 1..65_536u32 {
        cache.insert(
            &format!("cold-{i}.example"),
            vec![IpAddr::V4(Ipv4Addr::new(
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ))],
        );
    }
    assert_eq!(cache.stats().0, 65_536);
    assert_eq!(cache.stats().1, 65_536);

    // Touch the short-TTL CDN record so its logical last_hit tick is newest.
    assert_eq!(cache.get("hot-cdn.example"), Some(hot_ip.clone()));

    // Trigger a miss flood so maintain() shrinks 65536 -> 32768.
    for i in 0..100u32 {
        assert!(cache.get(&format!("nxdomain-{i}.example")).is_none());
    }

    let started = Instant::now();
    let shrank = cache.maintain(Duration::from_secs(600));
    let elapsed = started.elapsed();

    assert!(shrank, "65536->32768 shrink must reclaim backing capacity");
    assert!(
        elapsed < Duration::from_secs(1),
        "65536->32768 maintain() took too long: {elapsed:?}"
    );
    let (len_after, cap_after, _, _) = cache.stats();
    assert_eq!(cap_after, 32_768);
    assert_eq!(len_after, 32_768);

    // Hot short-TTL CDN record MUST survive; earliest cold long-TTL records must be evicted.
    assert_eq!(cache.get("hot-cdn.example"), Some(hot_ip));
    assert!(cache.get("cold-1.example").is_none());
    assert!(cache.get("cold-100.example").is_none());
    assert!(cache.get("cold-65535.example").is_some());
}

#[tokio::test]
async fn message_cache_h8_batch_shrink_preserves_hot_short_ttl_over_cold_long_ttl() {
    let cache = MessageCache::with_perf(32, 64, true);

    // Insert hot short-TTL (10s) record first.
    let hot_req = make_query(1, "hot-cdn.example.");
    cache
        .lookup_or_exchange(&hot_req, None, || async {
            Ok(make_a_response(
                1,
                "hot-cdn.example.",
                10,
                Ipv4Addr::new(198, 51, 100, 10),
            ))
        })
        .await
        .unwrap();

    // Grow to 64 with healthy reuse and populate 63 cold long-TTL (3600s) entries.
    for _ in 0..40 {
        cache
            .lookup_or_exchange(&hot_req, None, || async { bail!("expected hit") })
            .await
            .unwrap();
    }
    for i in 1..64u32 {
        let name = format!("cold-{i}.example.");
        let req = make_query((i + 10) as u16, &name);
        let name_owned = name.clone();
        cache
            .lookup_or_exchange(&req, None, || async move {
                Ok(make_a_response(
                    (i + 10) as u16,
                    &name_owned,
                    3600,
                    Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8),
                ))
            })
            .await
            .unwrap();
    }
    assert_eq!(cache.stats().0, 64);
    assert_eq!(cache.stats().1, 64);

    // Hit hot-cdn.example last so it has the highest logical last_hit tick.
    cache
        .lookup_or_exchange(&hot_req, None, || async { bail!("expected hit") })
        .await
        .unwrap();

    // Generate enough misses (non-cacheable ServFail) so maintain() shrinks 64 -> 32.
    for i in 0..500u32 {
        let name = format!("flood-{i}.example.");
        let req = make_query((i + 1000) as u16, &name);
        let name_owned = name.clone();
        cache
            .lookup_or_exchange(&req, None, || async move {
                let mut r = Message::new();
                r.set_id((i + 1000) as u16)
                    .set_message_type(MessageType::Response)
                    .set_response_code(ResponseCode::ServFail)
                    .add_query(Query::query(
                        Name::from_ascii(&name_owned).unwrap(),
                        RecordType::A,
                    ));
                Ok(r)
            })
            .await
            .unwrap();
    }

    assert!(cache.maintain(Duration::from_secs(600)));
    assert_eq!(cache.stats().0, 32);
    assert_eq!(cache.stats().1, 32);

    // Hot short-TTL entry survived; earliest cold long-TTL entry was evicted.
    cache
        .lookup_or_exchange(&hot_req, None, || async {
            bail!("hot entry must survive shrink")
        })
        .await
        .unwrap();

    let cold_req = make_query(999, "cold-1.example.");
    let cold_missed = Arc::new(AtomicUsize::new(0));
    let cold_missed_ref = Arc::clone(&cold_missed);
    cache
        .lookup_or_exchange(&cold_req, None, || async move {
            cold_missed_ref.fetch_add(1, Ordering::SeqCst);
            Ok(make_a_response(
                999,
                "cold-1.example.",
                3600,
                Ipv4Addr::new(10, 0, 0, 1),
            ))
        })
        .await
        .unwrap();
    assert_eq!(cold_missed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn answer_cache_m1_decay_recovers_from_cold_flood_and_reacts_to_late_flood() {
    // Part 1: Cold-start miss flood shrinks, then decays so steady hits allow prompt recovery.
    let cache = AnswerCache::with_perf(Duration::from_secs(300), 4, 64, true);
    for i in 0..200u32 {
        let _ = cache.get(&format!("cold-flood-{i}.example"));
    }
    for i in 0..4u8 {
        cache.insert(
            &format!("seed-{i}.example"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, i + 1))],
        );
    }
    // Several maintain ticks decay the stale miss flood.
    for _ in 0..5 {
        cache.maintain(Duration::from_secs(600));
    }
    let (_, _, _, misses_after_decay) = cache.stats();
    assert!(
        misses_after_decay <= 10,
        "stale misses should decay promptly, got {misses_after_decay}"
    );

    // Steady hits on seed entries now restore healthy reuse and allow growth past 4.
    for _ in 0..4 {
        assert!(cache.get("seed-0.example").is_some());
    }
    cache.insert(
        "grow-1.example",
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))],
    );
    assert!(
        cache.stats().1 > 4,
        "cache should recover and grow after decay + hits, got cap={}",
        cache.stats().1
    );

    // Part 2: Huge historical hits followed by sustained miss flood shrinks within a few ticks.
    let steady = AnswerCache::with_perf(Duration::from_secs(300), 4, 32, true);
    for i in 0..32u8 {
        steady.insert(
            &format!("steady-{i}.example"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, i + 1))],
        );
    }
    assert_eq!(steady.stats().1, 32);
    // Accumulate huge historical hit count.
    for _ in 0..5_000 {
        assert!(steady.get("steady-0.example").is_some());
    }
    let cap_peak = steady.stats().1;
    assert_eq!(cap_peak, 32);

    // Sustained miss flood (100 misses per maintain tick) must shrink within <= 12 ticks.
    let mut shrank_cap = false;
    for tick in 0..12u32 {
        for j in 0..100u32 {
            let _ = steady.get(&format!("late-flood-{tick}-{j}.example"));
        }
        steady.maintain(Duration::from_secs(600));
        if steady.stats().1 < cap_peak {
            shrank_cap = true;
            break;
        }
    }
    assert!(
        shrank_cap,
        "cache with huge historical hits must shrink under sustained miss flood, stats={:?}",
        steady.stats()
    );
}

#[tokio::test]
async fn message_cache_m1_decay_recovers_from_cold_flood_and_reacts_to_late_flood() {
    let cache = MessageCache::with_perf(4, 32, true);
    // Seed 4 valid entries and build huge historical hits, growing to cap 32.
    for i in 0..32u32 {
        let name = format!("steady-{i}.example.");
        let req = make_query((i + 1) as u16, &name);
        let name_owned = name.clone();
        cache
            .lookup_or_exchange(&req, None, || async move {
                Ok(make_a_response(
                    (i + 1) as u16,
                    &name_owned,
                    300,
                    Ipv4Addr::new(192, 0, 2, (i + 1) as u8),
                ))
            })
            .await
            .unwrap();
    }
    assert_eq!(cache.stats().1, 32);
    let hot_req = make_query(100, "steady-0.example.");
    for _ in 0..2_000 {
        cache
            .lookup_or_exchange(&hot_req, None, || async { bail!("expected hit") })
            .await
            .unwrap();
    }

    // Sustained ServFail miss flood shrinks within a few maintain ticks.
    let mut shrank_cap = false;
    for tick in 0..12u32 {
        for j in 0..100u32 {
            let name = format!("late-{tick}-{j}.example.");
            let req = make_query((j + 1) as u16, &name);
            let name_owned = name.clone();
            cache
                .lookup_or_exchange(&req, None, || async move {
                    let mut r = Message::new();
                    r.set_id((j + 1) as u16)
                        .set_message_type(MessageType::Response)
                        .set_response_code(ResponseCode::ServFail)
                        .add_query(Query::query(
                            Name::from_ascii(&name_owned).unwrap(),
                            RecordType::A,
                        ));
                    Ok(r)
                })
                .await
                .unwrap();
        }
        cache.maintain(Duration::from_secs(600));
        if cache.stats().1 < 32 {
            shrank_cap = true;
            break;
        }
    }
    assert!(
        shrank_cap,
        "MessageCache must shrink under sustained flood despite huge prior hits: {:?}",
        cache.stats()
    );
}

#[tokio::test]
async fn answer_and_message_cache_l1_maintain_returns_true_only_on_backing_shrink() {
    // 1 naturally expired entry in AnswerCache returns maintain() == false.
    let ans_single = AnswerCache::with_config(Duration::from_millis(20), 64);
    ans_single.insert(
        "expire-one.example",
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
    );
    std::thread::sleep(Duration::from_millis(35));
    assert!(!ans_single.maintain(Duration::from_secs(60)));
    assert_eq!(ans_single.stats().0, 0);

    // Backing capacity shrink (64 -> 0) returns maintain() == true, then false once shrunk.
    let ans_bulk = AnswerCache::with_config(Duration::from_millis(20), 64);
    for i in 0..64u8 {
        ans_bulk.insert(
            &format!("bulk-{i}.example"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, i + 1))],
        );
    }
    std::thread::sleep(Duration::from_millis(35));
    assert!(ans_bulk.maintain(Duration::from_secs(60)));
    assert_eq!(ans_bulk.stats().0, 0);
    assert!(!ans_bulk.maintain(Duration::from_secs(60)));

    // 1 naturally expired entry out of 64 active entries also returns maintain() == false
    // because remaining len (63) does not warrant shrinking the backing map.
    let ans_partial = AnswerCache::with_config(Duration::from_secs(60), 64);
    ans_partial
        .lookup_or_resolve::<_, _, anyhow::Error>("short-one.example", || async {
            Ok((
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 9, 1))],
                Duration::from_millis(20),
            ))
        })
        .await
        .unwrap();
    for i in 1..64u8 {
        ans_partial.insert(
            &format!("long-{i}.example"),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 9, i + 1))],
        );
    }
    std::thread::sleep(Duration::from_millis(35));
    assert!(!ans_partial.maintain(Duration::from_secs(600)));
    assert_eq!(ans_partial.stats().0, 63);

    // 1 evicted entry in MessageCache with tiny backing capacity returns maintain() == false.
    let req = make_query(1, "expire-one.example.");
    let msg_single_dyn = MessageCache::with_perf(4, 64, true);
    msg_single_dyn
        .lookup_or_exchange(&req, None, || async {
            Ok(make_a_response(
                1,
                "expire-one.example.",
                60,
                Ipv4Addr::new(10, 0, 0, 1),
            ))
        })
        .await
        .unwrap();
    std::thread::sleep(Duration::from_millis(25));
    assert!(!msg_single_dyn.maintain(Duration::from_millis(10)));
    assert_eq!(msg_single_dyn.stats().0, 0);

    // Backing capacity shrink (32 idle entries -> 0) returns maintain() == true, then false.
    let msg_bulk = MessageCache::with_perf(4, 64, true);
    for i in 0..32u32 {
        let name = format!("bulk-{i}.example.");
        let r = make_query((i + 1) as u16, &name);
        let name_owned = name.clone();
        msg_bulk
            .lookup_or_exchange(&r, None, || async move {
                Ok(make_a_response(
                    (i + 1) as u16,
                    &name_owned,
                    60,
                    Ipv4Addr::new(10, 0, 1, (i + 1) as u8),
                ))
            })
            .await
            .unwrap();
    }
    std::thread::sleep(Duration::from_millis(25));
    assert!(msg_bulk.maintain(Duration::from_millis(10)));
    assert_eq!(msg_bulk.stats().0, 0);
    assert!(!msg_bulk.maintain(Duration::from_millis(10)));
}
