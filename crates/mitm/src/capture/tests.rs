use super::*;
use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

const LIMITS: CaptureLimits = CaptureLimits {
    entries: 10,
    body: 1024,
    connection: 1 << 20,
    total: 1 << 20,
};

fn memory(limits: CaptureLimits) -> Arc<CaptureStore> {
    Arc::new(CaptureStore::in_memory(true, limits).unwrap())
}

fn file(dir: &Path, limits: CaptureLimits) -> CaptureStore {
    let config = CaptureConfig {
        enable: true,
        persist: true,
        max_entries: limits.entries,
        max_body_size: limits.body,
        max_connection_size: limits.connection,
        max_size: limits.total,
    };
    CaptureStore::open(&config, dir, None).unwrap()
}

fn exchange(host: &str, url: &str) -> CapturedExchange {
    CapturedExchange {
        summary: CaptureSummary {
            timestamp: now_rfc3339(),
            protocol: url.split("://").next().unwrap().into(),
            method: "GET".into(),
            host: host.into(),
            url: url.into(),
            status: 200,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn frame(payload: &[u8]) -> NewFrame<'_> {
    NewFrame {
        direction: "c2s",
        protocol_tag: "tcp".into(),
        summary: "data".into(),
        length: payload.len(),
        payload,
        ..Default::default()
    }
}

fn connection(store: &Arc<CaptureStore>, network: &str) -> ConnectionGuard {
    let metadata = json!({"process": "curl", "process_path": "/usr/bin/curl", "uid": 1000});
    let Value::Object(metadata) = metadata else {
        unreachable!()
    };
    let (source, target) = ("192.0.2.1:5000".to_owned(), "example.org:443".to_owned());
    ConnectionGuard::new(
        store.clone(),
        network,
        source,
        target,
        metadata,
        Arc::default(),
    )
}

fn ids(list: &[CaptureSummary]) -> Vec<u64> {
    list.iter().map(|summary| summary.id).collect()
}

#[test]
fn evicts_the_oldest_records_and_filters() {
    let store = memory(CaptureLimits {
        entries: 3,
        ..LIMITS
    });
    let first = store.record(exchange("a.test", "http://a.test/1"));
    let mut https = exchange("b.test", "https://b.test/2");
    https.summary.mitm = true;
    https.summary.rewritten = true;
    let second = store.record(https);
    let third = store.record(exchange("a.test", "ws://a.test/3"));
    let fourth = store.record(exchange("c.test", "http://c.test/4"));
    assert!(store.get(first).is_none() && store.get(second).is_some());
    assert_eq!(
        ids(&store.list(&Default::default())),
        [fourth, third, second]
    );

    let find = |query: CaptureQuery| ids(&store.list(&query));
    let protocol = Some("ws, https".into());
    assert_eq!(
        find(CaptureQuery {
            protocol,
            ..Default::default()
        }),
        [third, second]
    );
    let host = Some("A.test".into());
    assert_eq!(
        find(CaptureQuery {
            host,
            ..Default::default()
        }),
        [third]
    );
    let (before_id, limit) = (Some(fourth), Some(1));
    assert_eq!(
        find(CaptureQuery {
            before_id,
            limit,
            ..Default::default()
        }),
        [third]
    );
    let (mitm, rewritten) = (Some(true), Some(true));
    assert_eq!(
        find(CaptureQuery {
            mitm,
            rewritten,
            ..Default::default()
        }),
        [second]
    );

    store.clear();
    assert!(store.is_empty() && store.get(fourth).is_none());
}

#[test]
fn finds_records_by_their_connection() {
    let store = memory(LIMITS);
    store.record(exchange("a.test", "http://a.test/"));
    let udp = PacketCapture::start(
        connection(&store, "udp"),
        "quic",
        "b.test",
        Some(443),
        Map::new(),
    );
    let wanted = store.list(&Default::default())[0].clone();
    let find = |query: CaptureQuery| ids(&store.list(&query));
    for query in [
        CaptureQuery {
            network: Some("udp".into()),
            ..Default::default()
        },
        CaptureQuery {
            process: Some("bin/cur".into()),
            ..Default::default()
        },
        CaptureQuery {
            search: Some("192.0.2.1:5000".into()),
            ..Default::default()
        },
        CaptureQuery {
            search: Some("1000".into()),
            ..Default::default()
        },
        CaptureQuery {
            connection_id: wanted.connection.as_ref().map(|c| c.id),
            ..Default::default()
        },
    ] {
        assert_eq!(find(query.clone()), [wanted.id], "{query:?}");
    }
    drop(udp);
}

#[test]
fn saves_records_and_frames() {
    let dir = tempfile::tempdir().unwrap();
    let id = {
        let store = file(dir.path(), LIMITS);
        let mut saved = exchange("ws.test", "wss://ws.test/chat");
        saved.detail.request_headers = vec![("a".into(), "b".into())];
        saved.detail.response_body = store.encode_body(b"answer");
        let id = store.record(saved);
        store.record_frame(id, frame(b"hello \xff"));
        store.record_frame(id, frame(b"text"));
        store.flush();
        id
    };
    let store = file(dir.path(), LIMITS);
    let saved = store.get(id).unwrap();
    assert_eq!(saved.detail.request_headers, [("a".into(), "b".into())]);
    assert_eq!(saved.detail.response_body.data.as_deref(), Some("answer"));
    let json = serde_json::to_value(&saved).unwrap();
    assert_eq!(json["response_body"], "answer");
    assert_eq!(json["response_body_encoding"], "utf8");
    assert_eq!(json["host"], "ws.test");

    let page = store.list_frames(id, 1, 10).unwrap();
    assert_eq!((page.total, page.frames.len()), (2, 1));
    assert_eq!(page.frames[0].payload_base64, BASE64.encode("text"));
    assert_eq!(page.frames[0].text_preview.as_deref(), Some("text"));
    assert_eq!(store.record(exchange("b.test", "http://b.test/")), id + 1);
}

#[test]
fn replaces_a_database_of_another_format() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("capture.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE capture_exchanges (id INTEGER PRIMARY KEY, host TEXT);
             CREATE TABLE capture_frames (id INTEGER PRIMARY KEY, payload_base64 TEXT);
             INSERT INTO capture_exchanges VALUES (7, 'old.test');",
        )
        .unwrap();
    let store = file(dir.path(), LIMITS);
    assert!(store.is_empty());
    let id = store.record(exchange("a.test", "http://a.test/"));
    store.record_frame(id, frame(b"x"));
    assert_eq!(store.list_frames(id, 0, 10).unwrap().frames.len(), 1);
    assert_eq!(store.persist_stats(), CapturePersistStats::default());
}

#[test]
fn limits_the_content_of_each_connection() {
    let store = memory(CaptureLimits {
        connection: 10,
        ..LIMITS
    });
    let guard = connection(&store, "tcp");
    let info = guard.info.clone();
    let new = |url: &str| {
        let mut exchange = exchange("a.test", url);
        exchange.summary.method = STREAM.into();
        exchange.summary.connection = Some(info.clone());
        exchange
    };
    let id = store.record(new("tcp://a.test:1"));
    for _ in 0..3 {
        store.record_frame(id, frame(b"1234567"));
    }
    let summary = store.get(id).unwrap().summary;
    assert_eq!((summary.captured_size, summary.request_size), (10, 21));
    assert_eq!(summary.frame_count, 3);
    assert!(summary.limited);
    let page = store.list_frames(id, 0, 10).unwrap();
    let sizes: Vec<_> = page
        .frames
        .iter()
        .map(|f| (f.length, f.payload_base64.len()))
        .collect();
    assert_eq!(sizes, [(7, 12), (7, 4)]);

    // Another request of the same connection shares the limit, another connection does not.
    let mut later = new("http://a.test/");
    later.detail.response_body = store.encode_body(b"body");
    let later = store.get(store.record(later)).unwrap();
    assert!(later.summary.limited && later.detail.response_body.truncated);
    assert!(later.detail.response_body.data.is_none());
    let other = PacketCapture::start(connection(&store, "udp"), "udp", "b", Some(1), Map::new());
    other.packet("c2s", b"1234567", "UDP".into());
    assert_eq!(store.list(&Default::default())[0].captured_size, 7);

    store.set_max_connection_size(0);
    other.packet("c2s", b"1234567", "UDP".into());
    let summary = store.list(&Default::default())[0].clone();
    assert_eq!((summary.captured_size, summary.frame_count), (7, 2));
}

#[test]
fn evicts_records_above_the_total_size() {
    let dir = tempfile::tempdir().unwrap();
    let store = file(
        dir.path(),
        CaptureLimits {
            total: 100,
            connection: 100,
            ..LIMITS
        },
    );
    let old = store.record(exchange("a.test", "ws://a.test/"));
    store.record_frame(old, frame(&[b'x'; 60]));
    let new = store.record(exchange("b.test", "ws://b.test/"));
    store.record_frame(new, frame(&[b'y'; 60]));
    assert_eq!(ids(&store.list(&Default::default())), [new]);
    assert_eq!(store.size(), 60);
    // Its connection can still be open.
    assert_eq!(store.record_frame(old, frame(b"x")), 0);
    store.flush();
    let rows = store.records.database.read(|conn| {
        conn.query_row(
            "SELECT (SELECT COUNT(*) FROM capture_exchanges), (SELECT COUNT(*) FROM capture_frames)",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
    });
    assert_eq!(rows, Some((1, 1)));
}

#[test]
fn a_slow_disk_neither_fills_the_memory_nor_undoes_a_clear() {
    let dir = tempfile::tempdir().unwrap();
    {
        let limits = CaptureLimits {
            total: 1 << 30,
            connection: 1 << 30,
            ..LIMITS
        };
        let store = file(dir.path(), limits);
        let secret = store.record(exchange("secret.test", "wss://secret.test/"));
        store.flush();
        let blocker = Connection::open(dir.path().join("capture.db")).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let payload = vec![0u8; 1 << 20];
        for _ in 0..db::QUEUE_BYTES / payload.len() + 8 {
            store.record_frame(secret, frame(&payload));
        }
        assert!(store.persist_stats().dropped_writes >= 7);
        for _ in 0..db::QUEUE_CAPACITY + db::BATCH {
            store.record(exchange("busy.test", "http://busy.test/"));
        }
        store.clear();
        blocker.execute_batch("COMMIT").unwrap();
        store.record(exchange("after.test", "http://after.test/"));
        store.flush();
        store.record(exchange("last.test", "http://last.test/"));
        store.flush();
    }
    let hosts = file(dir.path(), LIMITS).list(&Default::default());
    assert!(
        hosts
            .iter()
            .all(|s| ["after.test", "last.test"].contains(&s.host.as_str()))
    );
    assert_eq!(hosts[0].host, "last.test");
}

#[test]
fn counts_failed_writes() {
    let store = memory(LIMITS);
    let id = store.record(exchange("a.test", "ws://a.test/"));
    store
        .records
        .database
        .read(|conn| conn.execute_batch("DROP TABLE capture_frames"));
    store.record_frame(id, frame(b"x"));
    store.flush();
    assert!(store.persist_stats().failed_writes > 0);
}

#[test]
fn a_reload_goes_on_with_the_records() {
    let dir = tempfile::tempdir().unwrap();
    for persist in [true, false] {
        let config = |enable, max_entries| CaptureConfig {
            enable,
            persist,
            max_entries,
            ..Default::default()
        };
        let old = CaptureStore::open(&config(true, 5), dir.path(), None).unwrap();
        let id = old.record(exchange("a.test", "ws://a.test/"));
        let new = CaptureStore::open(&config(false, 2), dir.path(), Some(&old)).unwrap();
        assert!(old.is_enabled() && !new.is_enabled());
        old.record_frame(id, frame(b"late"));
        assert_eq!(new.list_frames(id, 0, 10).unwrap().frames.len(), 1);
        for _ in 0..3 {
            new.record(exchange("b.test", "http://b.test/"));
        }
        assert_eq!(new.len(), 2);
    }
}

#[tokio::test]
async fn notes_how_a_connection_ends() {
    let store = memory(LIMITS);
    let run = async |end: fn(&End)| {
        let guard = connection(&store, "tcp");
        end(guard.end());
        in_connection(guard, async {
            let (connection, metadata) = current().unwrap();
            let mut exchange = exchange("a.test", "tcp://a.test:1");
            exchange.summary.connection = Some(connection);
            exchange.summary.metadata = Some(Value::Object(metadata));
            store.record(exchange);
            let open = store.list(&Default::default())[0]
                .connection
                .clone()
                .unwrap();
            assert_eq!((open.ended_ms, open.close), (None, None));
        })
        .await;
        let ended = store.list(&Default::default())[0]
            .connection
            .clone()
            .unwrap();
        assert!(ended.ended_ms.is_some());
        (ended.close.unwrap(), ended.closed_by)
    };
    assert_eq!(run(|_| {}).await, ("closed".into(), None));
    assert_eq!(run(End::timed_out).await, ("timeout".into(), None));
    let fin = run(|end| {
        end.fin(Side::Server);
        end.fin(Side::Client);
    });
    assert_eq!(fin.await, ("fin".into(), Some("server".into())));
    let rst = run(|end| {
        end.fin(Side::Server);
        end.reset(Side::Client);
        end.reset(Side::Server);
    });
    assert_eq!(rst.await, ("rst".into(), Some("client".into())));
}

#[tokio::test]
async fn watches_both_ends_of_a_stream() {
    let end = Arc::new(End::default());
    let (far, near) = duplex(64);
    let mut near = Watched::new(near, end.clone(), Side::Server);
    let mut far = far;
    far.write_all(b"x").await.unwrap();
    assert_eq!(near.read(&mut [0; 8]).await.unwrap(), 1);
    assert!(end.is_open());
    far.shutdown().await.unwrap();
    assert_eq!(near.read(&mut [0; 8]).await.unwrap(), 0);
    assert_eq!(end.describe(), ("fin", Some("server")));

    for (shut_down, close) in [(true, "fin"), (false, "rst")] {
        let end = Arc::new(End::default());
        let (client, bridge) = duplex(64);
        let mut client = ClientEnd::new(client, end.clone());
        let mut bridge = Watched::new(bridge, end.clone(), Side::Client);
        if shut_down {
            client.shutdown().await.unwrap();
            bridge.read_to_end(&mut Vec::new()).await.unwrap();
        }
        drop(client);
        assert_eq!(end.describe(), (close, Some("client")));
    }
}

#[test]
fn encodes_text_and_binary_bodies() {
    let store = memory(CaptureLimits { body: 7, ..LIMITS });
    let text = store.encode_body("你好世界".as_bytes());
    assert_eq!(
        (text.data.as_deref(), text.encoding.as_str(), text.truncated),
        (Some("你好"), "utf8", true)
    );
    let binary = store.encode_body(&[0x00, 0x01, 0xff, 0xfe]);
    assert_eq!(
        (
            binary.data.as_deref(),
            binary.encoding.as_str(),
            binary.truncated
        ),
        (Some("AAH//g=="), "base64", false)
    );

    let emoji = "🚀你好世界";
    for cap in 0..=emoji.len() {
        let (body, encoding, truncated) = encode_body_capped(emoji.as_bytes(), cap);
        assert_eq!(truncated, cap < emoji.len());
        assert_eq!(encoding, if cap == 0 { "none" } else { "utf8" });
        assert!(body.is_none_or(|body| cap > 0 && body.len() <= cap));
    }
}

#[test]
fn concurrent_records_stay_in_order() {
    let store = memory(CaptureLimits {
        entries: 20,
        ..LIMITS
    });
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..50 {
                    store.record(exchange("a.test", "http://a.test/"));
                }
            });
        }
    });
    let expected: Vec<u64> = (181..=200).rev().collect();
    assert_eq!(ids(&store.list(&Default::default())), expected);
    assert!(store.get(181).is_some() && store.get(180).is_none());
}
