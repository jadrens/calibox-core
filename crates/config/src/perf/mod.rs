mod profiles;

#[cfg(test)]
mod tests;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use profiles::ProfileDefaults;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PerfProfile {
    #[serde(alias = "low-memory")]
    LowMem,
    LowCompute,
    ClientLite,
    #[default]
    #[serde(alias = "balanced")]
    Client,
    ClientHeavy,
    ServerLite,
    Server,
    ServerHeavy,
    MaxThroughput,
    Dynamic,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpMatcherMode {
    #[default]
    Auto,
    BinarySearch,
    #[serde(rename = "dir24-8")]
    Dir24_8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DomainMatcherMode {
    #[default]
    Auto,
    Compact,
    Fast,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimdMode {
    #[default]
    Auto,
    Scalar,
    Simd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolvedIpMatcher {
    BinarySearch,
    #[serde(rename = "dir24-8")]
    Dir24_8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolvedDomainMatcher {
    Compact,
    Fast,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolvedSimd {
    Scalar,
    Simd,
}

/// When something that costs time or memory is looked up for the route rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindMode {
    Always,
    /// Only if a rule needs it.
    #[default]
    OnDemand,
    Off,
}

impl FindMode {
    pub fn wanted(self, needed: bool) -> bool {
        match self {
            Self::Always => true,
            Self::OnDemand => needed,
            Self::Off => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct RoutePerfConfig {
    pub find_process: FindMode,
    pub find_uid: FindMode,
    pub find_gid: FindMode,
    pub find_geoasn: FindMode,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PerfConfig {
    pub profile: PerfProfile,
    pub route: RoutePerfConfig,
    pub ip_matcher: IpMatcherMode,
    pub domain_matcher: DomainMatcherMode,
    pub checksum: SimdMode,
    pub salamander_xor: SimdMode,
    pub gf256_fec: SimdMode,
    pub relay_buffer_kb: Option<usize>,
    pub splice_pipe_kb: Option<usize>,
    pub tun_tcp_buffer_kb: Option<usize>,
    pub dir24_8_min_ranges: Option<usize>,
    pub huge_pages: Option<bool>,
    pub route_cache_size: Option<usize>,
    pub route_cache_ttl_secs: Option<u64>,
    pub dns_answer_cache_size: Option<usize>,
    pub dns_message_cache_size: Option<usize>,
    pub stats_batch_kb: Option<usize>,
    pub stats_batch_ops: Option<u16>,
    pub stats_max_buckets: Option<usize>,
    pub allocator_arenas: Option<usize>,
    pub allocator_trim: Option<bool>,
    pub sqlite_cache_kb: Option<usize>,
    pub dynamic_scaling: Option<bool>,
    pub dynamic_shrink_idle_secs: Option<u64>,
    pub dynamic_tick_secs: Option<u64>,
    // Tokio runtime & scheduler tuning
    pub worker_threads: Option<usize>,
    pub max_blocking_threads: Option<usize>,
    pub thread_stack_kb: Option<usize>,
    pub tokio_event_interval: Option<u32>,
    pub tokio_global_queue_interval: Option<u32>,
    // Kernel socket & zero-copy datapath tuning
    pub tcp_splice: Option<bool>,
    pub tcp_nodelay: Option<bool>,
    pub tcp_listen_backlog: Option<u32>,
    pub tcp_keepalive_secs: Option<u32>,
    pub tcp_recv_buffer_kb: Option<usize>,
    pub tcp_send_buffer_kb: Option<usize>,
    pub udp_recv_buffer_kb: Option<usize>,
    pub udp_send_buffer_kb: Option<usize>,
    // UDP session queues & FullCone NAT tuning
    pub udp_session_idle_secs: Option<u64>,
    pub udp_channel_capacity: Option<usize>,
    pub fullcone_max_bindings: Option<usize>,
    // Concurrency & warm tunnel pools
    pub dns_max_concurrent: Option<usize>,
    pub probe_concurrency: Option<usize>,
    pub tun_icmp_concurrency: Option<usize>,
    pub icmp_mux_pool_size: Option<usize>,
    pub icmp_mux_idle_secs: Option<u64>,
    // Global ADTP transport defaults (inheritable by per-node `transport.config.perf`)
    pub adtp_conn_window_kb: Option<usize>,
    pub adtp_stream_window_kb: Option<usize>,
    pub adtp_fec_max_window: Option<u8>,
    pub adtp_replay_window: Option<usize>,
    pub adtp_slab_pool_kb: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ResolvedPerf {
    pub profile: PerfProfile,
    pub route: RoutePerfConfig,
    pub ip_matcher: ResolvedIpMatcher,
    pub domain_matcher: ResolvedDomainMatcher,
    pub checksum: ResolvedSimd,
    pub salamander_xor: ResolvedSimd,
    pub gf256_fec: ResolvedSimd,
    pub relay_buffer_bytes: usize,
    pub splice_pipe_bytes: usize,
    pub tun_tcp_buffer_bytes: u32,
    pub dir24_8_min_ranges: usize,
    pub huge_pages: bool,
    pub route_cache_min: usize,
    pub route_cache_max: usize,
    pub route_cache_ttl_secs: u64,
    pub dns_answer_cache_min: usize,
    pub dns_answer_cache_max: usize,
    pub dns_message_cache_min: usize,
    pub dns_message_cache_max: usize,
    pub stats_batch_kb: usize,
    pub stats_batch_ops: u16,
    pub stats_max_buckets: usize,
    pub allocator_arenas: usize,
    pub allocator_trim: bool,
    pub sqlite_cache_kb: usize,
    pub dynamic_scaling: bool,
    pub dynamic_shrink_idle_secs: u64,
    pub dynamic_tick_secs: u64,
    // Tokio runtime & scheduler tuning
    pub worker_threads: usize,
    pub max_blocking_threads: usize,
    pub thread_stack_bytes: usize,
    pub tokio_event_interval: u32,
    pub tokio_global_queue_interval: u32,
    // Kernel socket & zero-copy datapath tuning
    pub tcp_splice: bool,
    pub tcp_nodelay: bool,
    pub tcp_listen_backlog: u32,
    pub tcp_keepalive_secs: u32,
    pub tcp_recv_buffer_bytes: usize,
    pub tcp_send_buffer_bytes: usize,
    pub udp_recv_buffer_bytes: usize,
    pub udp_send_buffer_bytes: usize,
    // UDP session queues & FullCone NAT tuning
    pub udp_session_idle_secs: u64,
    pub udp_channel_capacity: usize,
    pub fullcone_max_bindings: usize,
    // Concurrency & warm tunnel pools
    pub dns_max_concurrent: usize,
    pub probe_concurrency: usize,
    pub tun_icmp_concurrency: usize,
    pub icmp_mux_pool_size: usize,
    pub icmp_mux_idle_secs: u64,
    // Global ADTP transport defaults
    pub adtp_conn_window_bytes: usize,
    pub adtp_stream_window_bytes: usize,
    pub adtp_fec_max_window: u8,
    pub adtp_replay_window: usize,
    pub adtp_slab_pool_bytes: usize,
}

fn cache_bounds(
    override_max: Option<usize>,
    default_min: usize,
    default_max: usize,
    dynamic: bool,
) -> (usize, usize) {
    let max = override_max.unwrap_or(default_max);
    if max == 0 {
        return (0, 0);
    }
    if !dynamic {
        return (max, max);
    }
    if override_max.is_some() {
        return ((max / 16).clamp(16.min(max), max), max);
    }
    if default_min == default_max {
        return (
            (default_max / 4).clamp(16.min(default_max), default_max),
            default_max,
        );
    }
    (default_min.min(max), max)
}

/// Runtime CPU SIMD capability check (AVX2/SSE2 on x86_64, NEON on aarch64).
pub fn cpu_supports_simd() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2") || std::arch::is_x86_feature_detected!("sse2")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("neon")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

impl PerfConfig {
    pub fn validate(&self) -> Result<()> {
        let d = ProfileDefaults::for_profile(self.profile);
        if let Some(kb) = self.relay_buffer_kb {
            ensure!(
                (4..=1024).contains(&kb),
                "perf.relay-buffer-kb must be between 4 and 1024"
            );
        }
        if let Some(kb) = self.splice_pipe_kb {
            ensure!(
                (16..=1024).contains(&kb),
                "perf.splice-pipe-kb must be between 16 and 1024"
            );
        }
        if let Some(kb) = self.tun_tcp_buffer_kb {
            ensure!(
                (8..=256).contains(&kb),
                "perf.tun-tcp-buffer-kb must be between 8 and 256"
            );
        }
        if let Some(ranges) = self.dir24_8_min_ranges {
            ensure!(
                (1..=65536).contains(&ranges),
                "perf.dir24-8-min-ranges must be between 1 and 65536"
            );
        }
        if let Some(size) = self.route_cache_size {
            ensure!(
                size <= 65536,
                "perf.route-cache-size must be between 0 and 65536"
            );
        }
        if let Some(secs) = self.route_cache_ttl_secs {
            ensure!(
                (5..=3600).contains(&secs),
                "perf.route-cache-ttl-secs must be between 5 and 3600"
            );
        }
        if let Some(size) = self.dns_answer_cache_size {
            ensure!(
                size <= 65536,
                "perf.dns-answer-cache-size must be between 0 and 65536"
            );
        }
        if let Some(size) = self.dns_message_cache_size {
            ensure!(
                size <= 65536,
                "perf.dns-message-cache-size must be between 0 and 65536"
            );
        }
        if let Some(kb) = self.stats_batch_kb {
            ensure!(
                (4..=1024).contains(&kb),
                "perf.stats-batch-kb must be between 4 and 1024"
            );
        }
        if let Some(ops) = self.stats_batch_ops {
            ensure!(
                (1..=512).contains(&ops),
                "perf.stats-batch-ops must be between 1 and 512"
            );
        }
        if let Some(buckets) = self.stats_max_buckets {
            ensure!(
                (64..=65536).contains(&buckets),
                "perf.stats-max-buckets must be between 64 and 65536"
            );
        }
        if let Some(arenas) = self.allocator_arenas {
            ensure!(
                arenas <= 128,
                "perf.allocator-arenas must be between 0 and 128"
            );
        }
        if let Some(kb) = self.sqlite_cache_kb {
            ensure!(
                (64..=16384).contains(&kb),
                "perf.sqlite-cache-kb must be between 64 and 16384"
            );
        }
        if let Some(secs) = self.dynamic_shrink_idle_secs {
            ensure!(
                (15..=3600).contains(&secs),
                "perf.dynamic-shrink-idle-secs must be between 15 and 3600"
            );
        }
        if let Some(secs) = self.dynamic_tick_secs {
            ensure!(
                (5..=600).contains(&secs),
                "perf.dynamic-tick-secs must be between 5 and 600"
            );
        }
        if let Some(threads) = self.worker_threads {
            ensure!(
                threads <= 256,
                "perf.worker-threads must be between 0 and 256"
            );
        }
        if let Some(threads) = self.max_blocking_threads {
            ensure!(
                (1..=512).contains(&threads),
                "perf.max-blocking-threads must be between 1 and 512"
            );
        }
        if let Some(kb) = self.thread_stack_kb {
            ensure!(
                (256..=16384).contains(&kb),
                "perf.thread-stack-kb must be between 256 and 16384"
            );
        }
        if let Some(interval) = self.tokio_event_interval {
            ensure!(
                (1..=1024).contains(&interval),
                "perf.tokio-event-interval must be between 1 and 1024"
            );
        }
        if let Some(interval) = self.tokio_global_queue_interval {
            ensure!(
                (1..=1024).contains(&interval),
                "perf.tokio-global-queue-interval must be between 1 and 1024"
            );
        }
        if let Some(backlog) = self.tcp_listen_backlog {
            ensure!(
                (16..=65535).contains(&backlog),
                "perf.tcp-listen-backlog must be between 16 and 65535"
            );
        }
        if let Some(secs) = self.tcp_keepalive_secs {
            ensure!(
                secs <= 7200,
                "perf.tcp-keepalive-secs must be between 0 and 7200"
            );
        }
        if let Some(kb) = self.tcp_recv_buffer_kb {
            ensure!(
                kb == 0 || (4..=16384).contains(&kb),
                "perf.tcp-recv-buffer-kb must be 0 or between 4 and 16384"
            );
        }
        if let Some(kb) = self.tcp_send_buffer_kb {
            ensure!(
                kb == 0 || (4..=16384).contains(&kb),
                "perf.tcp-send-buffer-kb must be 0 or between 4 and 16384"
            );
        }
        if let Some(kb) = self.udp_recv_buffer_kb {
            ensure!(
                kb == 0 || (16..=32768).contains(&kb),
                "perf.udp-recv-buffer-kb must be 0 or between 16 and 32768"
            );
        }
        if let Some(kb) = self.udp_send_buffer_kb {
            ensure!(
                kb == 0 || (16..=32768).contains(&kb),
                "perf.udp-send-buffer-kb must be 0 or between 16 and 32768"
            );
        }
        if let Some(secs) = self.udp_session_idle_secs {
            ensure!(
                (5..=3600).contains(&secs),
                "perf.udp-session-idle-secs must be between 5 and 3600"
            );
        }
        if let Some(cap) = self.udp_channel_capacity {
            ensure!(
                (8..=4096).contains(&cap),
                "perf.udp-channel-capacity must be between 8 and 4096"
            );
        }
        if let Some(max) = self.fullcone_max_bindings {
            ensure!(
                max <= 65536,
                "perf.fullcone-max-bindings must be between 0 and 65536"
            );
        }
        if let Some(max) = self.dns_max_concurrent {
            ensure!(
                (16..=65536).contains(&max),
                "perf.dns-max-concurrent must be between 16 and 65536"
            );
        }
        if let Some(max) = self.probe_concurrency {
            ensure!(
                (1..=256).contains(&max),
                "perf.probe-concurrency must be between 1 and 256"
            );
        }
        if let Some(max) = self.tun_icmp_concurrency {
            ensure!(
                (4..=4096).contains(&max),
                "perf.tun-icmp-concurrency must be between 4 and 4096"
            );
        }
        if let Some(pool) = self.icmp_mux_pool_size {
            ensure!(
                pool <= 128,
                "perf.icmp-mux-pool-size must be between 0 and 128"
            );
        }
        if let Some(secs) = self.icmp_mux_idle_secs {
            ensure!(
                (5..=600).contains(&secs),
                "perf.icmp-mux-idle-secs must be between 5 and 600"
            );
        }
        if let Some(kb) = self.adtp_conn_window_kb {
            ensure!(
                (64..=65536).contains(&kb),
                "perf.adtp-conn-window-kb must be between 64 and 65536"
            );
        }
        if let Some(kb) = self.adtp_stream_window_kb {
            ensure!(
                (16..=65536).contains(&kb),
                "perf.adtp-stream-window-kb must be between 16 and 65536"
            );
            let conn_kb = self.adtp_conn_window_kb.unwrap_or(d.adtp_conn_window_kb);
            ensure!(
                kb <= conn_kb,
                "perf.adtp-stream-window-kb cannot exceed perf.adtp-conn-window-kb"
            );
        }
        if let Some(win) = self.adtp_fec_max_window {
            ensure!(
                (1..=64).contains(&win),
                "perf.adtp-fec-max-window must be between 1 and 64"
            );
        }
        if let Some(win) = self.adtp_replay_window {
            ensure!(
                (64..=65536).contains(&win),
                "perf.adtp-replay-window must be between 64 and 65536"
            );
        }
        if let Some(kb) = self.adtp_slab_pool_kb {
            ensure!(
                kb <= 65536,
                "perf.adtp-slab-pool-kb must be between 0 and 65536"
            );
        }
        Ok(())
    }

    pub fn resolve(&self) -> ResolvedPerf {
        self.resolve_with_simd(cpu_supports_simd())
    }

    pub fn resolve_with_simd(&self, simd_supported: bool) -> ResolvedPerf {
        let d = ProfileDefaults::for_profile(self.profile);
        let auto_simd = if simd_supported {
            ResolvedSimd::Simd
        } else {
            ResolvedSimd::Scalar
        };
        let ip_matcher = match self.ip_matcher {
            IpMatcherMode::Auto => d.ip_matcher,
            IpMatcherMode::BinarySearch => ResolvedIpMatcher::BinarySearch,
            IpMatcherMode::Dir24_8 => ResolvedIpMatcher::Dir24_8,
        };
        let domain_matcher = match self.domain_matcher {
            DomainMatcherMode::Auto => d.domain_matcher,
            DomainMatcherMode::Compact => ResolvedDomainMatcher::Compact,
            DomainMatcherMode::Fast => ResolvedDomainMatcher::Fast,
        };
        let checksum = match self.checksum {
            SimdMode::Auto => auto_simd,
            SimdMode::Scalar => ResolvedSimd::Scalar,
            SimdMode::Simd => ResolvedSimd::Simd,
        };
        let salamander_xor = match self.salamander_xor {
            SimdMode::Auto => auto_simd,
            SimdMode::Scalar => ResolvedSimd::Scalar,
            SimdMode::Simd => ResolvedSimd::Simd,
        };
        let gf256_fec = match self.gf256_fec {
            SimdMode::Auto => auto_simd,
            SimdMode::Scalar => ResolvedSimd::Scalar,
            SimdMode::Simd => ResolvedSimd::Simd,
        };
        let dynamic_scaling = self.dynamic_scaling.unwrap_or(d.dynamic_scaling);
        let (route_cache_min, route_cache_max) = cache_bounds(
            self.route_cache_size,
            d.route_cache_min,
            d.route_cache_max,
            dynamic_scaling,
        );
        let (dns_answer_cache_min, dns_answer_cache_max) = cache_bounds(
            self.dns_answer_cache_size,
            d.dns_answer_cache_min,
            d.dns_answer_cache_max,
            dynamic_scaling,
        );
        let (dns_message_cache_min, dns_message_cache_max) = cache_bounds(
            self.dns_message_cache_size,
            d.dns_message_cache_min,
            d.dns_message_cache_max,
            dynamic_scaling,
        );
        let relay_buffer_kb = self.relay_buffer_kb.unwrap_or(d.relay_buffer_kb);
        let splice_pipe_kb = self.splice_pipe_kb.unwrap_or(d.splice_pipe_kb);
        let tun_tcp_buffer_kb = self.tun_tcp_buffer_kb.unwrap_or(d.tun_tcp_buffer_kb);
        let thread_stack_kb = self.thread_stack_kb.unwrap_or(d.thread_stack_kb);
        let tcp_recv_buffer_kb = self.tcp_recv_buffer_kb.unwrap_or(0);
        let tcp_send_buffer_kb = self.tcp_send_buffer_kb.unwrap_or(0);
        let udp_recv_buffer_kb = self.udp_recv_buffer_kb.unwrap_or(d.udp_recv_buffer_kb);
        let udp_send_buffer_kb = self.udp_send_buffer_kb.unwrap_or(d.udp_send_buffer_kb);
        let adtp_conn_window_kb = self.adtp_conn_window_kb.unwrap_or(d.adtp_conn_window_kb);
        let adtp_stream_window_kb = self
            .adtp_stream_window_kb
            .unwrap_or_else(|| d.adtp_stream_window_kb.min(adtp_conn_window_kb));
        let adtp_slab_pool_kb = self.adtp_slab_pool_kb.unwrap_or(d.adtp_slab_pool_kb);
        ResolvedPerf {
            profile: self.profile,
            route: self.route,
            ip_matcher,
            domain_matcher,
            checksum,
            salamander_xor,
            gf256_fec,
            relay_buffer_bytes: relay_buffer_kb * 1024,
            splice_pipe_bytes: splice_pipe_kb * 1024,
            tun_tcp_buffer_bytes: (tun_tcp_buffer_kb * 1024) as u32,
            dir24_8_min_ranges: self.dir24_8_min_ranges.unwrap_or(64),
            huge_pages: self.huge_pages.unwrap_or(d.huge_pages),
            route_cache_min,
            route_cache_max,
            route_cache_ttl_secs: self.route_cache_ttl_secs.unwrap_or(300),
            dns_answer_cache_min,
            dns_answer_cache_max,
            dns_message_cache_min,
            dns_message_cache_max,
            stats_batch_kb: self.stats_batch_kb.unwrap_or(d.stats_batch_kb),
            stats_batch_ops: self.stats_batch_ops.unwrap_or(d.stats_batch_ops),
            stats_max_buckets: self.stats_max_buckets.unwrap_or(d.stats_max_buckets),
            allocator_arenas: self.allocator_arenas.unwrap_or(d.allocator_arenas),
            allocator_trim: self.allocator_trim.unwrap_or(d.allocator_trim),
            sqlite_cache_kb: self.sqlite_cache_kb.unwrap_or(d.sqlite_cache_kb),
            dynamic_scaling,
            dynamic_shrink_idle_secs: self.dynamic_shrink_idle_secs.unwrap_or(120),
            dynamic_tick_secs: self.dynamic_tick_secs.unwrap_or(30),
            worker_threads: self.worker_threads.unwrap_or(d.worker_threads),
            max_blocking_threads: self.max_blocking_threads.unwrap_or(d.max_blocking_threads),
            thread_stack_bytes: thread_stack_kb * 1024,
            tokio_event_interval: self.tokio_event_interval.unwrap_or(d.tokio_event_interval),
            tokio_global_queue_interval: self
                .tokio_global_queue_interval
                .unwrap_or(d.tokio_global_queue_interval),
            tcp_splice: self.tcp_splice.unwrap_or(true),
            tcp_nodelay: self.tcp_nodelay.unwrap_or(true),
            tcp_listen_backlog: self.tcp_listen_backlog.unwrap_or(d.tcp_listen_backlog),
            tcp_keepalive_secs: self.tcp_keepalive_secs.unwrap_or(d.tcp_keepalive_secs),
            tcp_recv_buffer_bytes: tcp_recv_buffer_kb * 1024,
            tcp_send_buffer_bytes: tcp_send_buffer_kb * 1024,
            udp_recv_buffer_bytes: udp_recv_buffer_kb * 1024,
            udp_send_buffer_bytes: udp_send_buffer_kb * 1024,
            udp_session_idle_secs: self
                .udp_session_idle_secs
                .unwrap_or(d.udp_session_idle_secs),
            udp_channel_capacity: self.udp_channel_capacity.unwrap_or(d.udp_channel_capacity),
            fullcone_max_bindings: self
                .fullcone_max_bindings
                .unwrap_or(d.fullcone_max_bindings),
            dns_max_concurrent: self.dns_max_concurrent.unwrap_or(d.dns_max_concurrent),
            probe_concurrency: self.probe_concurrency.unwrap_or(d.probe_concurrency),
            tun_icmp_concurrency: self.tun_icmp_concurrency.unwrap_or(d.tun_icmp_concurrency),
            icmp_mux_pool_size: self.icmp_mux_pool_size.unwrap_or(d.icmp_mux_pool_size),
            icmp_mux_idle_secs: self.icmp_mux_idle_secs.unwrap_or(d.icmp_mux_idle_secs),
            adtp_conn_window_bytes: adtp_conn_window_kb * 1024,
            adtp_stream_window_bytes: adtp_stream_window_kb * 1024,
            adtp_fec_max_window: self.adtp_fec_max_window.unwrap_or(d.adtp_fec_max_window),
            adtp_replay_window: self.adtp_replay_window.unwrap_or(d.adtp_replay_window),
            adtp_slab_pool_bytes: adtp_slab_pool_kb * 1024,
        }
    }
}
