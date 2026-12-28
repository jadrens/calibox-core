use std::path::Path;

use anyhow::Result;

use super::*;
use crate::Config;

fn parse_with_perf(extra: &str) -> Result<Config> {
    let yaml = format!(
        "inbounds:\n  - {{ name: local, type: socks5, listen: '127.0.0.1:17891' }}\nroute:\n  - 'MATCH,DIRECT'\n{extra}\n"
    );
    Config::parse(Path::new("cfg.yaml"), &yaml)
}

#[test]
fn perf_profiles_resolve_defaults_and_simd_fallback() {
    let def = parse_with_perf("").unwrap();
    assert_eq!(def.perf, PerfConfig::default());
    let r = def.perf.resolve_with_simd(true);
    assert_eq!(r.profile, PerfProfile::Client);
    assert_eq!(r.ip_matcher, ResolvedIpMatcher::BinarySearch);
    assert_eq!(r.domain_matcher, ResolvedDomainMatcher::Compact);
    assert_eq!(r.checksum, ResolvedSimd::Simd);
    assert_eq!(r.salamander_xor, ResolvedSimd::Simd);
    assert_eq!(r.gf256_fec, ResolvedSimd::Simd);
    assert_eq!(r.relay_buffer_bytes, 64 * 1024);
    assert_eq!(r.linux.splice_pipe_bytes, 1024 * 1024);
    assert_eq!(r.tun_tcp_buffer_bytes, 64 * 1024);
    assert_eq!(r.dir24_8_min_ranges, 64);
    assert!(!r.linux.huge_pages);
    assert_eq!((r.route_cache_min, r.route_cache_max), (512, 512));
    assert_eq!(r.route_cache_ttl_secs, 300);
    assert_eq!(
        (r.dns_answer_cache_min, r.dns_answer_cache_max),
        (1024, 1024)
    );
    assert_eq!(
        (r.dns_message_cache_min, r.dns_message_cache_max),
        (2048, 2048)
    );
    assert_eq!(
        (r.stats_batch_kb, r.stats_batch_ops, r.stats_max_buckets),
        (64, 32, 1024)
    );
    assert_eq!(
        (
            r.linux.allocator_arenas,
            r.linux.allocator_trim,
            r.sqlite_cache_kb
        ),
        (4, true, 256)
    );
    assert!(!r.dynamic_scaling);
    assert_eq!((r.dynamic_shrink_idle_secs, r.dynamic_tick_secs), (120, 30));
    assert_eq!(
        (
            r.worker_threads,
            r.max_blocking_threads,
            r.thread_stack_bytes
        ),
        (0, 32, 4096 * 1024)
    );
    assert_eq!(
        (r.tokio_event_interval, r.tokio_global_queue_interval),
        (61, 31)
    );
    assert!(r.linux.tcp_splice);
    assert!(r.tcp_nodelay);
    assert_eq!((r.tcp_listen_backlog, r.tcp_keepalive_secs), (1024, 0));
    assert_eq!((r.tcp_recv_buffer_bytes, r.tcp_send_buffer_bytes), (0, 0));
    assert_eq!(
        (r.udp_recv_buffer_bytes, r.udp_send_buffer_bytes),
        (512 * 1024, 512 * 1024)
    );
    assert_eq!(
        (
            r.udp_session_idle_secs,
            r.udp_channel_capacity,
            r.fullcone_max_bindings
        ),
        (60, 64, 2048)
    );
    assert_eq!(
        (
            r.dns_max_concurrent,
            r.probe_concurrency,
            r.tun_icmp_concurrency
        ),
        (1024, 16, 256)
    );
    assert_eq!(
        (
            r.adtp_conn_window_bytes,
            r.adtp_stream_window_bytes,
            r.adtp_fec_max_window,
            r.adtp_replay_window,
            r.adtp_slab_pool_bytes
        ),
        (4096 * 1024, 1024 * 1024, 32, 2048, 2048 * 1024)
    );

    let low = parse_with_perf("perf:\n  profile: low-mem\n").unwrap();
    let rl = low.perf.resolve_with_simd(false);
    assert_eq!(rl.profile, PerfProfile::LowMem);
    assert_eq!(rl.ip_matcher, ResolvedIpMatcher::BinarySearch);
    assert_eq!(rl.domain_matcher, ResolvedDomainMatcher::Compact);
    assert_eq!(rl.checksum, ResolvedSimd::Scalar);
    assert_eq!(rl.salamander_xor, ResolvedSimd::Scalar);
    assert_eq!(rl.gf256_fec, ResolvedSimd::Scalar);
    assert_eq!(rl.relay_buffer_bytes, 16 * 1024);
    assert_eq!(rl.linux.splice_pipe_bytes, 64 * 1024);
    assert_eq!(rl.tun_tcp_buffer_bytes, 16 * 1024);
    assert!(!rl.linux.huge_pages);
    assert_eq!((rl.route_cache_min, rl.route_cache_max), (128, 128));
    assert_eq!(
        (rl.dns_answer_cache_min, rl.dns_answer_cache_max),
        (256, 256)
    );
    assert_eq!(
        (rl.dns_message_cache_min, rl.dns_message_cache_max),
        (512, 512)
    );
    assert_eq!(
        (rl.stats_batch_kb, rl.stats_batch_ops, rl.stats_max_buckets),
        (32, 16, 256)
    );
    assert_eq!(
        (
            rl.linux.allocator_arenas,
            rl.linux.allocator_trim,
            rl.sqlite_cache_kb
        ),
        (2, true, 128)
    );
    assert!(!rl.dynamic_scaling);
    assert_eq!(
        (
            rl.worker_threads,
            rl.max_blocking_threads,
            rl.thread_stack_bytes
        ),
        (2, 8, 1024 * 1024)
    );
    assert_eq!((rl.udp_recv_buffer_bytes, rl.udp_send_buffer_bytes), (0, 0));
    assert_eq!(
        (
            rl.udp_session_idle_secs,
            rl.udp_channel_capacity,
            rl.fullcone_max_bindings
        ),
        (30, 16, 256)
    );

    let max = parse_with_perf("perf:\n  profile: max-throughput\n").unwrap();
    let rm = max.perf.resolve_with_simd(true);
    assert_eq!(rm.profile, PerfProfile::MaxThroughput);
    assert_eq!(rm.ip_matcher, ResolvedIpMatcher::Dir24_8);
    assert_eq!(rm.domain_matcher, ResolvedDomainMatcher::Fast);
    assert_eq!(rm.checksum, ResolvedSimd::Simd);
    assert_eq!(rm.salamander_xor, ResolvedSimd::Simd);
    assert_eq!(rm.gf256_fec, ResolvedSimd::Simd);
    assert_eq!(rm.relay_buffer_bytes, 128 * 1024);
    assert_eq!(rm.linux.splice_pipe_bytes, 1024 * 1024);
    assert_eq!(rm.tun_tcp_buffer_bytes, 128 * 1024);
    assert!(rm.linux.huge_pages);
    assert_eq!((rm.route_cache_min, rm.route_cache_max), (1024, 1024));
    assert_eq!(
        (rm.dns_answer_cache_min, rm.dns_answer_cache_max),
        (4096, 4096)
    );
    assert_eq!(
        (rm.dns_message_cache_min, rm.dns_message_cache_max),
        (8192, 8192)
    );
    assert_eq!(
        (rm.stats_batch_kb, rm.stats_batch_ops, rm.stats_max_buckets),
        (256, 64, 2048)
    );
    assert_eq!(
        (
            rm.linux.allocator_arenas,
            rm.linux.allocator_trim,
            rm.sqlite_cache_kb
        ),
        (8, false, 1024)
    );
    assert!(!rm.dynamic_scaling);
    assert_eq!(
        (rm.tokio_event_interval, rm.tokio_global_queue_interval),
        (31, 15)
    );
    assert_eq!(rm.tcp_listen_backlog, 8192);
    assert_eq!(
        (rm.udp_recv_buffer_bytes, rm.udp_send_buffer_bytes),
        (4096 * 1024, 4096 * 1024)
    );
    assert_eq!(
        (
            rm.adtp_conn_window_bytes,
            rm.adtp_stream_window_bytes,
            rm.adtp_fec_max_window,
            rm.adtp_replay_window,
            rm.adtp_slab_pool_bytes
        ),
        (16384 * 1024, 4096 * 1024, 64, 4096, 8192 * 1024)
    );
}

#[test]
fn perf_all_ten_profiles() {
    let cases = [
        (
            "low-mem",
            PerfProfile::LowMem,
            ResolvedIpMatcher::BinarySearch,
            ResolvedDomainMatcher::Compact,
            false,
            (128, 128),
            (256, 256),
            (512, 512),
            (16, 64, 16),
            (32, 16, 256),
            (2, true, 128),
            false,
        ),
        (
            "low-compute",
            PerfProfile::LowCompute,
            ResolvedIpMatcher::BinarySearch,
            ResolvedDomainMatcher::Compact,
            false,
            (1024, 1024),
            (1024, 1024),
            (2048, 2048),
            (32, 128, 32),
            (128, 64, 512),
            (2, true, 256),
            false,
        ),
        (
            "client-lite",
            PerfProfile::ClientLite,
            ResolvedIpMatcher::BinarySearch,
            ResolvedDomainMatcher::Compact,
            false,
            (256, 256),
            (512, 512),
            (1024, 1024),
            (32, 128, 32),
            (64, 32, 512),
            (2, true, 256),
            false,
        ),
        (
            "client",
            PerfProfile::Client,
            ResolvedIpMatcher::BinarySearch,
            ResolvedDomainMatcher::Compact,
            false,
            (512, 512),
            (1024, 1024),
            (2048, 2048),
            (64, 1024, 64),
            (64, 32, 1024),
            (4, true, 256),
            false,
        ),
        (
            "client-heavy",
            PerfProfile::ClientHeavy,
            ResolvedIpMatcher::Dir24_8,
            ResolvedDomainMatcher::Fast,
            true,
            (2048, 2048),
            (2048, 2048),
            (4096, 4096),
            (128, 1024, 128),
            (128, 48, 2048),
            (4, true, 512),
            false,
        ),
        (
            "server-lite",
            PerfProfile::ServerLite,
            ResolvedIpMatcher::BinarySearch,
            ResolvedDomainMatcher::Compact,
            false,
            (0, 0),
            (512, 512),
            (1024, 1024),
            (32, 128, 32),
            (128, 48, 512),
            (4, true, 256),
            false,
        ),
        (
            "server",
            PerfProfile::Server,
            ResolvedIpMatcher::Dir24_8,
            ResolvedDomainMatcher::Fast,
            true,
            (0, 0),
            (4096, 4096),
            (8192, 8192),
            (64, 128, 64),
            (256, 64, 2048),
            (8, false, 512),
            false,
        ),
        (
            "server-heavy",
            PerfProfile::ServerHeavy,
            ResolvedIpMatcher::Dir24_8,
            ResolvedDomainMatcher::Fast,
            true,
            (0, 0),
            (16384, 16384),
            (32768, 32768),
            (32, 128, 64),
            (512, 128, 4096),
            (0, false, 1024),
            false,
        ),
        (
            "max-throughput",
            PerfProfile::MaxThroughput,
            ResolvedIpMatcher::Dir24_8,
            ResolvedDomainMatcher::Fast,
            true,
            (1024, 1024),
            (4096, 4096),
            (8192, 8192),
            (128, 1024, 128),
            (256, 64, 2048),
            (8, false, 1024),
            false,
        ),
        (
            "dynamic",
            PerfProfile::Dynamic,
            ResolvedIpMatcher::BinarySearch,
            ResolvedDomainMatcher::Compact,
            false,
            (64, 4096),
            (256, 8192),
            (512, 16384),
            (64, 1024, 64),
            (64, 32, 2048),
            (4, true, 256),
            true,
        ),
    ];

    for (name, expected, ip, domain, huge, route, dns_ans, dns_msg, bufs, stats, alloc, dynamic) in
        cases
    {
        let cfg = parse_with_perf(&format!("perf:\n  profile: {name}\n")).unwrap();
        let r = cfg.perf.resolve_with_simd(true);
        assert_eq!(r.profile, expected, "profile {name}");
        assert_eq!(r.ip_matcher, ip, "ip_matcher {name}");
        assert_eq!(r.domain_matcher, domain, "domain_matcher {name}");
        assert_eq!(r.linux.huge_pages, huge, "huge_pages {name}");
        assert!(r.win.precise_timer && r.win.udp_segmentation, "win {name}");
        let coalescing = expected == PerfProfile::MaxThroughput;
        assert_eq!(r.win.udp_coalescing, coalescing, "win {name}");
        assert_eq!(
            (r.route_cache_min, r.route_cache_max),
            route,
            "route {name}"
        );
        assert_eq!(
            (r.dns_answer_cache_min, r.dns_answer_cache_max),
            dns_ans,
            "dns_ans {name}"
        );
        assert_eq!(
            (r.dns_message_cache_min, r.dns_message_cache_max),
            dns_msg,
            "dns_msg {name}"
        );
        assert_eq!(
            (
                r.relay_buffer_bytes / 1024,
                r.linux.splice_pipe_bytes / 1024,
                (r.tun_tcp_buffer_bytes / 1024) as usize
            ),
            bufs,
            "bufs {name}"
        );
        assert_eq!(
            (r.stats_batch_kb, r.stats_batch_ops, r.stats_max_buckets),
            stats,
            "stats {name}"
        );
        assert_eq!(
            (
                r.linux.allocator_arenas,
                r.linux.allocator_trim,
                r.sqlite_cache_kb
            ),
            alloc,
            "alloc {name}"
        );
        assert_eq!(r.dynamic_scaling, dynamic, "dynamic {name}");
    }
}

#[test]
fn perf_dynamic_scaling_and_cache_bounds() {
    let cfg = parse_with_perf(
        r#"
perf:
  profile: client
  dynamic-scaling: true
  route-cache-size: 2048
  dns-answer-cache-size: 0
  dns-message-cache-size: 8
  dynamic-shrink-idle-secs: 45
  dynamic-tick-secs: 10
"#,
    )
    .unwrap();
    let r = cfg.perf.resolve_with_simd(true);
    assert!(r.dynamic_scaling);
    assert_eq!((r.route_cache_min, r.route_cache_max), (128, 2048));
    assert_eq!((r.dns_answer_cache_min, r.dns_answer_cache_max), (0, 0));
    assert_eq!((r.dns_message_cache_min, r.dns_message_cache_max), (8, 8));
    assert_eq!(r.dynamic_shrink_idle_secs, 45);
    assert_eq!(r.dynamic_tick_secs, 10);

    let disabled = parse_with_perf(
        r#"
perf:
  profile: dynamic
  dynamic-scaling: false
"#,
    )
    .unwrap();
    let rd = disabled.perf.resolve_with_simd(true);
    assert!(!rd.dynamic_scaling);
    assert_eq!((rd.route_cache_min, rd.route_cache_max), (4096, 4096));
    assert_eq!(
        (rd.dns_answer_cache_min, rd.dns_answer_cache_max),
        (8192, 8192)
    );
    assert_eq!(
        (rd.dns_message_cache_min, rd.dns_message_cache_max),
        (16384, 16384)
    );
}

#[test]
fn l3_client_profile_with_dynamic_scaling_has_non_degenerate_range() {
    let cfg = parse_with_perf(
        r#"
perf:
  profile: client
  dynamic-scaling: true
"#,
    )
    .unwrap();
    let r = cfg.perf.resolve_with_simd(true);
    assert!(r.dynamic_scaling);
    assert_eq!((r.route_cache_min, r.route_cache_max), (128, 512));
    assert_eq!(
        (r.dns_answer_cache_min, r.dns_answer_cache_max),
        (256, 1024)
    );
    assert_eq!(
        (r.dns_message_cache_min, r.dns_message_cache_max),
        (512, 2048)
    );
    assert!(r.route_cache_min < r.route_cache_max);
    assert!(r.dns_answer_cache_min < r.dns_answer_cache_max);
    assert!(r.dns_message_cache_min < r.dns_message_cache_max);

    // Zero-sized caches (e.g. server route cache) stay (0, 0) even with dynamic-scaling: true.
    let srv = parse_with_perf(
        r#"
perf:
  profile: server
  dynamic-scaling: true
"#,
    )
    .unwrap();
    let rs = srv.perf.resolve_with_simd(true);
    assert_eq!((rs.route_cache_min, rs.route_cache_max), (0, 0));
    assert_eq!(
        (rs.dns_answer_cache_min, rs.dns_answer_cache_max),
        (1024, 4096)
    );
    assert_eq!(
        (rs.dns_message_cache_min, rs.dns_message_cache_max),
        (2048, 8192)
    );

    // Small default_max (< 16) never panics in clamp.
    assert_eq!(cache_bounds(ProfileOr::Profile, 8, 8, true), (8, 8));
}

#[test]
fn perf_individual_overrides_and_bounds_validation() {
    let custom = parse_with_perf(
        r#"
perf:
  profile: low-mem
  ip-matcher: dir24-8
  domain-matcher: fast
  checksum: scalar
  salamander-xor: simd
  gf256-fec: scalar
  linux:
    tcp-splice: false
    splice-pipe-kb: 1024
    huge-pages: true
    allocator-arenas: 0
    allocator-trim: false
  win:
    precise-timer: false
    udp-segmentation: false
    udp-coalescing: true
  relay-buffer-kb: 4
  tun-tcp-buffer-kb: 256
  dir24-8-min-ranges: 128
  route-cache-size: 2048
  route-cache-ttl-secs: 600
  dns-answer-cache-size: 4096
  dns-message-cache-size: 8192
  stats-batch-kb: 512
  stats-batch-ops: 256
  stats-max-buckets: 4096
  sqlite-cache-kb: 2048
  dynamic-scaling: false
  dynamic-shrink-idle-secs: 60
  dynamic-tick-secs: 15
  worker-threads: 6
  max-blocking-threads: 96
  thread-stack-kb: 2048
  tokio-event-interval: 45
  tokio-global-queue-interval: 21
  tcp-nodelay: false
  tcp-listen-backlog: 4096
  tcp-keepalive-secs: 90
  tcp-recv-buffer-kb: 512
  tcp-send-buffer-kb: 1024
  udp-recv-buffer-kb: 2048
  udp-send-buffer-kb: 4096
  udp-session-idle-secs: 180
  udp-channel-capacity: 256
  fullcone-max-bindings: 4096
  dns-max-concurrent: 2048
  probe-concurrency: 48
  tun-icmp-concurrency: 128
  adtp-conn-window-kb: 8192
  adtp-stream-window-kb: 2048
  adtp-fec-max-window: 48
  adtp-replay-window: 4096
  adtp-slab-pool-kb: 4096
"#,
    )
    .unwrap();
    let rc = custom.perf.resolve_with_simd(true);
    assert_eq!(rc.ip_matcher, ResolvedIpMatcher::Dir24_8);
    assert_eq!(rc.domain_matcher, ResolvedDomainMatcher::Fast);
    assert_eq!(rc.checksum, ResolvedSimd::Scalar);
    assert_eq!(rc.salamander_xor, ResolvedSimd::Simd);
    assert_eq!(rc.gf256_fec, ResolvedSimd::Scalar);
    assert_eq!(rc.relay_buffer_bytes, 4 * 1024);
    assert_eq!(rc.linux.splice_pipe_bytes, 1024 * 1024);
    assert_eq!(rc.tun_tcp_buffer_bytes, 256 * 1024);
    assert_eq!(rc.dir24_8_min_ranges, 128);
    assert!(rc.linux.huge_pages);
    assert_eq!((rc.route_cache_min, rc.route_cache_max), (2048, 2048));
    assert_eq!(rc.route_cache_ttl_secs, 600);
    assert_eq!(
        (rc.dns_answer_cache_min, rc.dns_answer_cache_max),
        (4096, 4096)
    );
    assert_eq!(
        (rc.dns_message_cache_min, rc.dns_message_cache_max),
        (8192, 8192)
    );
    assert_eq!(
        (rc.stats_batch_kb, rc.stats_batch_ops, rc.stats_max_buckets),
        (512, 256, 4096)
    );
    assert_eq!(
        (
            rc.linux.allocator_arenas,
            rc.linux.allocator_trim,
            rc.sqlite_cache_kb
        ),
        (0, false, 2048)
    );
    assert!(!rc.dynamic_scaling);
    assert_eq!(
        (rc.dynamic_shrink_idle_secs, rc.dynamic_tick_secs),
        (60, 15)
    );
    assert_eq!(
        (
            rc.worker_threads,
            rc.max_blocking_threads,
            rc.thread_stack_bytes
        ),
        (6, 96, 2048 * 1024)
    );
    assert_eq!(
        (rc.tokio_event_interval, rc.tokio_global_queue_interval),
        (45, 21)
    );
    assert!(!rc.linux.tcp_splice);
    assert_eq!(
        (
            rc.win.precise_timer,
            rc.win.udp_segmentation,
            rc.win.udp_coalescing
        ),
        (false, false, true)
    );
    assert!(!rc.tcp_nodelay);
    assert_eq!((rc.tcp_listen_backlog, rc.tcp_keepalive_secs), (4096, 90));
    assert_eq!(
        (rc.tcp_recv_buffer_bytes, rc.tcp_send_buffer_bytes),
        (512 * 1024, 1024 * 1024)
    );
    assert_eq!(
        (rc.udp_recv_buffer_bytes, rc.udp_send_buffer_bytes),
        (2048 * 1024, 4096 * 1024)
    );
    assert_eq!(
        (
            rc.udp_session_idle_secs,
            rc.udp_channel_capacity,
            rc.fullcone_max_bindings
        ),
        (180, 256, 4096)
    );
    assert_eq!(
        (
            rc.dns_max_concurrent,
            rc.probe_concurrency,
            rc.tun_icmp_concurrency
        ),
        (2048, 48, 128)
    );
    assert_eq!(
        (
            rc.adtp_conn_window_bytes,
            rc.adtp_stream_window_bytes,
            rc.adtp_fec_max_window,
            rc.adtp_replay_window,
            rc.adtp_slab_pool_bytes
        ),
        (8192 * 1024, 2048 * 1024, 48, 4096, 4096 * 1024)
    );

    // Lowering only adtp-conn-window-kb automatically clamps implicit adtp-stream-window-kb.
    let clamped =
        parse_with_perf("perf:\n  profile: client\n  adtp-conn-window-kb: 256\n").unwrap();
    let rcl = clamped.perf.resolve_with_simd(true);
    assert_eq!(rcl.adtp_conn_window_bytes, 256 * 1024);
    assert_eq!(rcl.adtp_stream_window_bytes, 256 * 1024);

    for bad in [
        "perf:\n  relay-buffer-kb: 3",
        "perf:\n  relay-buffer-kb: 1025",
        "perf:\n  linux: { splice-pipe-kb: 15 }",
        "perf:\n  linux: { splice-pipe-kb: 1025 }",
        "perf:\n  tun-tcp-buffer-kb: 7",
        "perf:\n  tun-tcp-buffer-kb: 257",
        "perf:\n  dir24-8-min-ranges: 0",
        "perf:\n  dir24-8-min-ranges: 65537",
        "perf:\n  route-cache-size: 65537",
        "perf:\n  route-cache-ttl-secs: 4",
        "perf:\n  route-cache-ttl-secs: 3601",
        "perf:\n  dns-answer-cache-size: 65537",
        "perf:\n  dns-message-cache-size: 65537",
        "perf:\n  stats-batch-kb: 3",
        "perf:\n  stats-batch-kb: 1025",
        "perf:\n  stats-batch-ops: 0",
        "perf:\n  stats-batch-ops: 513",
        "perf:\n  stats-max-buckets: 63",
        "perf:\n  stats-max-buckets: 65537",
        "perf:\n  linux: { allocator-arenas: 129 }",
        "perf:\n  sqlite-cache-kb: 63",
        "perf:\n  sqlite-cache-kb: 16385",
        "perf:\n  dynamic-shrink-idle-secs: 14",
        "perf:\n  dynamic-shrink-idle-secs: 3601",
        "perf:\n  dynamic-tick-secs: 4",
        "perf:\n  dynamic-tick-secs: 601",
        "perf:\n  worker-threads: 257",
        "perf:\n  max-blocking-threads: 0",
        "perf:\n  max-blocking-threads: 513",
        "perf:\n  thread-stack-kb: 128",
        "perf:\n  thread-stack-kb: 16385",
        "perf:\n  tokio-event-interval: 0",
        "perf:\n  tokio-event-interval: 1025",
        "perf:\n  tokio-global-queue-interval: 0",
        "perf:\n  tokio-global-queue-interval: 1025",
        "perf:\n  tcp-listen-backlog: 15",
        "perf:\n  tcp-listen-backlog: 65536",
        "perf:\n  tcp-keepalive-secs: 7201",
        "perf:\n  tcp-recv-buffer-kb: 3",
        "perf:\n  tcp-recv-buffer-kb: 16385",
        "perf:\n  tcp-send-buffer-kb: 2",
        "perf:\n  udp-recv-buffer-kb: 15",
        "perf:\n  udp-recv-buffer-kb: 32769",
        "perf:\n  udp-send-buffer-kb: 8",
        "perf:\n  udp-session-idle-secs: 4",
        "perf:\n  udp-session-idle-secs: 3601",
        "perf:\n  udp-channel-capacity: 7",
        "perf:\n  udp-channel-capacity: 4097",
        "perf:\n  fullcone-max-bindings: 65537",
        "perf:\n  dns-max-concurrent: 15",
        "perf:\n  dns-max-concurrent: 65537",
        "perf:\n  probe-concurrency: 0",
        "perf:\n  probe-concurrency: 257",
        "perf:\n  tun-icmp-concurrency: 3",
        "perf:\n  tun-icmp-concurrency: 4097",
        "perf:\n  adtp-conn-window-kb: 63",
        "perf:\n  adtp-stream-window-kb: 15",
        "perf:\n  adtp-conn-window-kb: 512\n  adtp-stream-window-kb: 1024",
        "perf:\n  adtp-fec-max-window: 0",
        "perf:\n  adtp-fec-max-window: 65",
        "perf:\n  adtp-replay-window: 63",
        "perf:\n  adtp-slab-pool-kb: 65537",
        "perf:\n  unknown-field: true",
        "perf:\n  tcp-splice: true",
        "perf:\n  linux: { relay-buffer-kb: 64 }",
        "perf:\n  precise-timer: true",
        "perf:\n  win: { tcp-splice: true }",
        "perf:\n  win: { precise-timer: 1 }",
        "perf:\n  profile: turbo",
        "perf:\n  profile: max-throughout",
    ] {
        assert!(
            parse_with_perf(bad).is_err(),
            "invalid perf config must fail: {bad}"
        );
    }
}

#[test]
fn every_field_defaults_to_profile() {
    let defaults = serde_json::to_value(PerfConfig::default()).unwrap();
    let mut yaml = String::from("perf:\n  profile: server\n");
    let fields = |value: &serde_json::Value, indent: &str| -> String {
        let fields = value.as_object().unwrap().iter();
        fields
            .filter(|(field, _)| !["profile", "route", "linux", "win"].contains(&field.as_str()))
            .map(|(field, value)| {
                assert_eq!(value, "profile", "{field}");
                format!("{indent}{field}: profile\n")
            })
            .collect()
    };
    yaml += &fields(&defaults, "  ");
    for block in ["linux", "win"] {
        yaml += &format!("  {block}:\n");
        yaml += &fields(&defaults[block], "    ");
    }
    let written = parse_with_perf(&yaml).unwrap().perf;
    let omitted = parse_with_perf("perf: { profile: server }").unwrap().perf;
    assert_eq!(written, omitted);
    assert_eq!(written.resolve(), omitted.resolve());
}

#[test]
fn fields_take_profile_or_a_value() {
    let perf = |fields: &str| parse_with_perf(&format!("perf: {{ {fields} }}")).map(|c| c.perf);
    let p = perf(
        "checksum: auto, ip-matcher: dir24-8, linux: { huge-pages: true }, stats-batch-ops: 8",
    )
    .unwrap();
    assert_eq!(p.checksum, Set(SimdMode::Auto));
    assert_eq!(p.ip_matcher, Set(ResolvedIpMatcher::Dir24_8));
    assert_eq!((p.linux.huge_pages, p.stats_batch_ops), (Set(true), Set(8)));
    assert_eq!(p.salamander_xor, ProfileOr::Profile);
    for (fields, expected) in [
        ("ip-matcher: auto", "unknown variant `auto`"),
        ("relay-buffer-kb: auto", "or `profile`"),
        (
            "linux: { huge-pages: 1 }",
            "expected a boolean, or `profile`",
        ),
        ("relay-buffer-kb: -1", "or `profile`"),
        ("adtp-fec-max-window: 300", "or `profile`"),
        ("relay-buffer-kb: 2", "between 4 and 1024"),
    ] {
        let error = format!("{:#}", perf(fields).unwrap_err());
        assert!(error.contains(expected), "{fields}: {error}");
    }
}

#[test]
fn the_protocol_is_detected_on_demand_by_default() {
    let modes = |yaml: &str| {
        parse_with_perf(yaml).map(|c| {
            let route = c.perf.resolve().route;
            (route.find_protocol, route.find_server_first_protocol)
        })
    };
    use FindMode::{Always, Off, OnDemand};
    for profile in ["low-mem", "client", "server", "dynamic"] {
        let yaml = format!("perf: {{ profile: {profile} }}");
        assert_eq!(modes(&yaml).unwrap(), (OnDemand, OnDemand), "{profile}");
    }
    for (value, expected) in [("always", Always), ("on-demand", OnDemand), ("off", Off)] {
        let yaml = format!("perf: {{ route: {{ find-protocol: {value} }} }}");
        assert_eq!(modes(&yaml).unwrap(), (expected, OnDemand));
        let yaml = format!("perf: {{ route: {{ find-server-first-protocol: {value} }} }}");
        assert_eq!(modes(&yaml).unwrap(), (OnDemand, expected));
    }
    assert!(modes("perf: { route: { find-protocol: true } }").is_err());
    assert!(modes("perf: { sniff: { find-server-first-protocol: off } }").is_err());
}

#[test]
fn geo_data_takes_less_memory_with_the_low_mem_profile() {
    let modes = |yaml: &str| {
        let perf = parse_with_perf(yaml).unwrap().perf.resolve();
        (perf.geoip_load_mode, perf.geosite_load_mode)
    };
    use LoadMode::{LowMem, Standard};
    assert_eq!(modes("perf: {}"), (Standard, Standard));
    assert_eq!(modes("perf: { profile: low-mem }"), (LowMem, LowMem));
    let yaml = "perf: { profile: low-mem, route: { geoip-load-mode: standard, geosite-load-mode: profile } }";
    assert_eq!(modes(yaml), (Standard, LowMem));
}
