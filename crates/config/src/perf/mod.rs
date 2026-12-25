mod profiles;
mod value;

#[cfg(test)]
mod tests;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use ProfileOr::Set;
use profiles::ProfileDefaults;
pub use value::ProfileOr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PerfProfile {
    LowMem,
    LowCompute,
    ClientLite,
    #[default]
    Client,
    ClientHeavy,
    ServerLite,
    Server,
    ServerHeavy,
    MaxThroughput,
    Dynamic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimdMode {
    /// `Simd` if the CPU supports it.
    Auto,
    Scalar,
    Simd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResolvedIpMatcher {
    BinarySearch,
    #[serde(rename = "dir24-8")]
    Dir24_8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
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

/// When something that costs time or memory is looked up or loaded for the route rules.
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
    /// One question to the kernel: the UID and the mark, with eBPF also the GID. The search for the
    /// process starts with the socket, so it needs this too.
    pub find_socket: FindMode,
    /// The name, the path and the GID.
    pub find_process: FindMode,
    /// What the first data of the client shows: the protocol, and the domain where the sniffer looks
    /// for one that does not replace the destination. `Off` also covers the next one.
    pub find_protocol: FindMode,
    /// The same on TCP ports where the server usually speaks first, because this waits there.
    pub find_server_first_protocol: FindMode,
    pub load_asndata: FindMode,
    pub load_geoip: FindMode,
    pub load_geosite: FindMode,
    pub geoip_load_mode: ProfileOr<LoadMode>,
    pub geosite_load_mode: ProfileOr<LoadMode>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoadMode {
    Standard,
    /// Takes less memory, but a bit more time.
    LowMem,
}

/// Only has an effect on Linux and Android. Accepted everywhere, so that devices can share a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct LinuxPerfConfig {
    pub tcp_splice: ProfileOr<bool>,
    pub splice_pipe_kb: ProfileOr<usize>,
    pub huge_pages: ProfileOr<bool>,
    /// Like `allocator_trim`, only with glibc.
    pub allocator_arenas: ProfileOr<usize>,
    pub allocator_trim: ProfileOr<bool>,
}

/// Only has an effect on Windows. Accepted everywhere, like `LinuxPerfConfig`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct WinPerfConfig {
    pub precise_timer: ProfileOr<bool>,
    pub udp_segmentation: ProfileOr<bool>,
    pub udp_coalescing: ProfileOr<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PerfConfig {
    pub profile: PerfProfile,
    pub route: RoutePerfConfig,
    pub linux: LinuxPerfConfig,
    pub win: WinPerfConfig,
    pub ip_matcher: ProfileOr<ResolvedIpMatcher>,
    pub domain_matcher: ProfileOr<ResolvedDomainMatcher>,
    pub checksum: ProfileOr<SimdMode>,
    pub salamander_xor: ProfileOr<SimdMode>,
    pub gf256_fec: ProfileOr<SimdMode>,
    pub relay_buffer_kb: ProfileOr<usize>,
    pub tun_tcp_buffer_kb: ProfileOr<usize>,
    pub dir24_8_min_ranges: ProfileOr<usize>,
    pub route_cache_size: ProfileOr<usize>,
    pub route_cache_ttl_secs: ProfileOr<u64>,
    pub dns_answer_cache_size: ProfileOr<usize>,
    pub dns_message_cache_size: ProfileOr<usize>,
    pub stats_batch_kb: ProfileOr<usize>,
    pub stats_batch_ops: ProfileOr<u16>,
    pub stats_max_buckets: ProfileOr<usize>,
    pub sqlite_cache_kb: ProfileOr<usize>,
    pub dynamic_scaling: ProfileOr<bool>,
    pub dynamic_shrink_idle_secs: ProfileOr<u64>,
    pub dynamic_tick_secs: ProfileOr<u64>,
    // Tokio runtime & scheduler tuning
    pub worker_threads: ProfileOr<usize>,
    pub max_blocking_threads: ProfileOr<usize>,
    pub thread_stack_kb: ProfileOr<usize>,
    pub tokio_event_interval: ProfileOr<u32>,
    pub tokio_global_queue_interval: ProfileOr<u32>,
    // Socket tuning
    pub tcp_nodelay: ProfileOr<bool>,
    pub tcp_listen_backlog: ProfileOr<u32>,
    pub tcp_keepalive_secs: ProfileOr<u32>,
    pub tcp_recv_buffer_kb: ProfileOr<usize>,
    pub tcp_send_buffer_kb: ProfileOr<usize>,
    pub udp_recv_buffer_kb: ProfileOr<usize>,
    pub udp_send_buffer_kb: ProfileOr<usize>,
    // UDP session queues & FullCone NAT tuning
    pub udp_session_idle_secs: ProfileOr<u64>,
    pub udp_channel_capacity: ProfileOr<usize>,
    pub fullcone_max_bindings: ProfileOr<usize>,
    // Concurrency
    pub dns_max_concurrent: ProfileOr<usize>,
    pub probe_concurrency: ProfileOr<usize>,
    pub tun_icmp_concurrency: ProfileOr<usize>,
    // Global ADTP transport defaults (inheritable by per-node `transport.config.perf`)
    pub adtp_conn_window_kb: ProfileOr<usize>,
    pub adtp_stream_window_kb: ProfileOr<usize>,
    pub adtp_fec_max_window: ProfileOr<u8>,
    pub adtp_replay_window: ProfileOr<usize>,
    pub adtp_slab_pool_kb: ProfileOr<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ResolvedLinuxPerf {
    pub tcp_splice: bool,
    pub splice_pipe_bytes: usize,
    pub huge_pages: bool,
    pub allocator_arenas: usize,
    pub allocator_trim: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ResolvedWinPerf {
    pub precise_timer: bool,
    pub udp_segmentation: bool,
    pub udp_coalescing: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ResolvedPerf {
    pub profile: PerfProfile,
    pub route: RoutePerfConfig,
    pub linux: ResolvedLinuxPerf,
    pub win: ResolvedWinPerf,
    pub geoip_load_mode: LoadMode,
    pub geosite_load_mode: LoadMode,
    pub ip_matcher: ResolvedIpMatcher,
    pub domain_matcher: ResolvedDomainMatcher,
    pub checksum: ResolvedSimd,
    pub salamander_xor: ResolvedSimd,
    pub gf256_fec: ResolvedSimd,
    pub relay_buffer_bytes: usize,
    pub tun_tcp_buffer_bytes: u32,
    pub dir24_8_min_ranges: usize,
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
    // Socket tuning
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
    // Concurrency
    pub dns_max_concurrent: usize,
    pub probe_concurrency: usize,
    pub tun_icmp_concurrency: usize,
    // Global ADTP transport defaults
    pub adtp_conn_window_bytes: usize,
    pub adtp_stream_window_bytes: usize,
    pub adtp_fec_max_window: u8,
    pub adtp_replay_window: usize,
    pub adtp_slab_pool_bytes: usize,
}

fn cache_bounds(
    size: ProfileOr<usize>,
    default_min: usize,
    default_max: usize,
    dynamic: bool,
) -> (usize, usize) {
    let max = size.unwrap_or(default_max);
    if max == 0 {
        return (0, 0);
    }
    if !dynamic {
        return (max, max);
    }
    if matches!(size, Set(_)) {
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
        if let Set(kb) = self.relay_buffer_kb {
            ensure!(
                (4..=1024).contains(&kb),
                "perf.relay-buffer-kb must be between 4 and 1024"
            );
        }
        if let Set(kb) = self.linux.splice_pipe_kb {
            ensure!(
                (16..=1024).contains(&kb),
                "perf.linux.splice-pipe-kb must be between 16 and 1024"
            );
        }
        if let Set(kb) = self.tun_tcp_buffer_kb {
            ensure!(
                (8..=256).contains(&kb),
                "perf.tun-tcp-buffer-kb must be between 8 and 256"
            );
        }
        if let Set(ranges) = self.dir24_8_min_ranges {
            ensure!(
                (1..=65536).contains(&ranges),
                "perf.dir24-8-min-ranges must be between 1 and 65536"
            );
        }
        if let Set(size) = self.route_cache_size {
            ensure!(
                size <= 65536,
                "perf.route-cache-size must be between 0 and 65536"
            );
        }
        if let Set(secs) = self.route_cache_ttl_secs {
            ensure!(
                (5..=3600).contains(&secs),
                "perf.route-cache-ttl-secs must be between 5 and 3600"
            );
        }
        if let Set(size) = self.dns_answer_cache_size {
            ensure!(
                size <= 65536,
                "perf.dns-answer-cache-size must be between 0 and 65536"
            );
        }
        if let Set(size) = self.dns_message_cache_size {
            ensure!(
                size <= 65536,
                "perf.dns-message-cache-size must be between 0 and 65536"
            );
        }
        if let Set(kb) = self.stats_batch_kb {
            ensure!(
                (4..=1024).contains(&kb),
                "perf.stats-batch-kb must be between 4 and 1024"
            );
        }
        if let Set(ops) = self.stats_batch_ops {
            ensure!(
                (1..=512).contains(&ops),
                "perf.stats-batch-ops must be between 1 and 512"
            );
        }
        if let Set(buckets) = self.stats_max_buckets {
            ensure!(
                (64..=65536).contains(&buckets),
                "perf.stats-max-buckets must be between 64 and 65536"
            );
        }
        if let Set(arenas) = self.linux.allocator_arenas {
            ensure!(
                arenas <= 128,
                "perf.linux.allocator-arenas must be between 0 and 128"
            );
        }
        if let Set(kb) = self.sqlite_cache_kb {
            ensure!(
                (64..=16384).contains(&kb),
                "perf.sqlite-cache-kb must be between 64 and 16384"
            );
        }
        if let Set(secs) = self.dynamic_shrink_idle_secs {
            ensure!(
                (15..=3600).contains(&secs),
                "perf.dynamic-shrink-idle-secs must be between 15 and 3600"
            );
        }
        if let Set(secs) = self.dynamic_tick_secs {
            ensure!(
                (5..=600).contains(&secs),
                "perf.dynamic-tick-secs must be between 5 and 600"
            );
        }
        if let Set(threads) = self.worker_threads {
            ensure!(
                threads <= 256,
                "perf.worker-threads must be between 0 and 256"
            );
        }
        if let Set(threads) = self.max_blocking_threads {
            ensure!(
                (1..=512).contains(&threads),
                "perf.max-blocking-threads must be between 1 and 512"
            );
        }
        if let Set(kb) = self.thread_stack_kb {
            ensure!(
                (256..=16384).contains(&kb),
                "perf.thread-stack-kb must be between 256 and 16384"
            );
        }
        if let Set(interval) = self.tokio_event_interval {
            ensure!(
                (1..=1024).contains(&interval),
                "perf.tokio-event-interval must be between 1 and 1024"
            );
        }
        if let Set(interval) = self.tokio_global_queue_interval {
            ensure!(
                (1..=1024).contains(&interval),
                "perf.tokio-global-queue-interval must be between 1 and 1024"
            );
        }
        if let Set(backlog) = self.tcp_listen_backlog {
            ensure!(
                (16..=65535).contains(&backlog),
                "perf.tcp-listen-backlog must be between 16 and 65535"
            );
        }
        if let Set(secs) = self.tcp_keepalive_secs {
            ensure!(
                secs <= 7200,
                "perf.tcp-keepalive-secs must be between 0 and 7200"
            );
        }
        if let Set(kb) = self.tcp_recv_buffer_kb {
            ensure!(
                kb == 0 || (4..=16384).contains(&kb),
                "perf.tcp-recv-buffer-kb must be 0 or between 4 and 16384"
            );
        }
        if let Set(kb) = self.tcp_send_buffer_kb {
            ensure!(
                kb == 0 || (4..=16384).contains(&kb),
                "perf.tcp-send-buffer-kb must be 0 or between 4 and 16384"
            );
        }
        if let Set(kb) = self.udp_recv_buffer_kb {
            ensure!(
                kb == 0 || (16..=32768).contains(&kb),
                "perf.udp-recv-buffer-kb must be 0 or between 16 and 32768"
            );
        }
        if let Set(kb) = self.udp_send_buffer_kb {
            ensure!(
                kb == 0 || (16..=32768).contains(&kb),
                "perf.udp-send-buffer-kb must be 0 or between 16 and 32768"
            );
        }
        if let Set(secs) = self.udp_session_idle_secs {
            ensure!(
                (5..=3600).contains(&secs),
                "perf.udp-session-idle-secs must be between 5 and 3600"
            );
        }
        if let Set(cap) = self.udp_channel_capacity {
            ensure!(
                (8..=4096).contains(&cap),
                "perf.udp-channel-capacity must be between 8 and 4096"
            );
        }
        if let Set(max) = self.fullcone_max_bindings {
            ensure!(
                max <= 65536,
                "perf.fullcone-max-bindings must be between 0 and 65536"
            );
        }
        if let Set(max) = self.dns_max_concurrent {
            ensure!(
                (16..=65536).contains(&max),
                "perf.dns-max-concurrent must be between 16 and 65536"
            );
        }
        if let Set(max) = self.probe_concurrency {
            ensure!(
                (1..=256).contains(&max),
                "perf.probe-concurrency must be between 1 and 256"
            );
        }
        if let Set(max) = self.tun_icmp_concurrency {
            ensure!(
                (4..=4096).contains(&max),
                "perf.tun-icmp-concurrency must be between 4 and 4096"
            );
        }
        if let Set(kb) = self.adtp_conn_window_kb {
            ensure!(
                (64..=65536).contains(&kb),
                "perf.adtp-conn-window-kb must be between 64 and 65536"
            );
        }
        if let Set(kb) = self.adtp_stream_window_kb {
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
        if let Set(win) = self.adtp_fec_max_window {
            ensure!(
                (1..=64).contains(&win),
                "perf.adtp-fec-max-window must be between 1 and 64"
            );
        }
        if let Set(win) = self.adtp_replay_window {
            ensure!(
                (64..=65536).contains(&win),
                "perf.adtp-replay-window must be between 64 and 65536"
            );
        }
        if let Set(kb) = self.adtp_slab_pool_kb {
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
        // The SIMD fields are `auto` on every profile.
        let simd = |mode: ProfileOr<SimdMode>| match mode.unwrap_or(SimdMode::Auto) {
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
        let load_mode = if self.profile == PerfProfile::LowMem {
            LoadMode::LowMem
        } else {
            LoadMode::Standard
        };
        let linux = self.linux;
        let relay_buffer_kb = self.relay_buffer_kb.unwrap_or(d.relay_buffer_kb);
        let tun_tcp_buffer_kb = self.tun_tcp_buffer_kb.unwrap_or(d.tun_tcp_buffer_kb);
        let thread_stack_kb = self.thread_stack_kb.unwrap_or(d.thread_stack_kb);
        let tcp_recv_buffer_kb = self.tcp_recv_buffer_kb.unwrap_or(0);
        let tcp_send_buffer_kb = self.tcp_send_buffer_kb.unwrap_or(0);
        let udp_recv_buffer_kb = self.udp_recv_buffer_kb.unwrap_or(d.udp_recv_buffer_kb);
        let udp_send_buffer_kb = self.udp_send_buffer_kb.unwrap_or(d.udp_send_buffer_kb);
        let adtp_conn_window_kb = self.adtp_conn_window_kb.unwrap_or(d.adtp_conn_window_kb);
        let adtp_stream_window_kb = self
            .adtp_stream_window_kb
            .unwrap_or(d.adtp_stream_window_kb.min(adtp_conn_window_kb));
        let adtp_slab_pool_kb = self.adtp_slab_pool_kb.unwrap_or(d.adtp_slab_pool_kb);
        ResolvedPerf {
            profile: self.profile,
            route: self.route,
            linux: ResolvedLinuxPerf {
                tcp_splice: linux.tcp_splice.unwrap_or(true),
                splice_pipe_bytes: linux.splice_pipe_kb.unwrap_or(d.splice_pipe_kb) * 1024,
                huge_pages: linux.huge_pages.unwrap_or(d.huge_pages),
                allocator_arenas: linux.allocator_arenas.unwrap_or(d.allocator_arenas),
                allocator_trim: linux.allocator_trim.unwrap_or(d.allocator_trim),
            },
            win: ResolvedWinPerf {
                precise_timer: self.win.precise_timer.unwrap_or(true),
                udp_segmentation: self.win.udp_segmentation.unwrap_or(true),
                udp_coalescing: self.win.udp_coalescing.unwrap_or(d.udp_coalescing),
            },
            geoip_load_mode: self.route.geoip_load_mode.unwrap_or(load_mode),
            geosite_load_mode: self.route.geosite_load_mode.unwrap_or(load_mode),
            ip_matcher: self.ip_matcher.unwrap_or(d.ip_matcher),
            domain_matcher: self.domain_matcher.unwrap_or(d.domain_matcher),
            checksum: simd(self.checksum),
            salamander_xor: simd(self.salamander_xor),
            gf256_fec: simd(self.gf256_fec),
            relay_buffer_bytes: relay_buffer_kb * 1024,
            tun_tcp_buffer_bytes: (tun_tcp_buffer_kb * 1024) as u32,
            dir24_8_min_ranges: self.dir24_8_min_ranges.unwrap_or(64),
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
            adtp_conn_window_bytes: adtp_conn_window_kb * 1024,
            adtp_stream_window_bytes: adtp_stream_window_kb * 1024,
            adtp_fec_max_window: self.adtp_fec_max_window.unwrap_or(d.adtp_fec_max_window),
            adtp_replay_window: self.adtp_replay_window.unwrap_or(d.adtp_replay_window),
            adtp_slab_pool_bytes: adtp_slab_pool_kb * 1024,
        }
    }
}
