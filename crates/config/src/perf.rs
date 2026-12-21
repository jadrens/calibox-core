use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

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
    #[serde(alias = "max-throughout")]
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PerfConfig {
    pub profile: PerfProfile,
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

struct ProfileDefaults {
    ip_matcher: ResolvedIpMatcher,
    domain_matcher: ResolvedDomainMatcher,
    huge_pages: bool,
    route_cache_min: usize,
    route_cache_max: usize,
    dns_answer_cache_min: usize,
    dns_answer_cache_max: usize,
    dns_message_cache_min: usize,
    dns_message_cache_max: usize,
    relay_buffer_kb: usize,
    splice_pipe_kb: usize,
    tun_tcp_buffer_kb: usize,
    stats_batch_kb: usize,
    stats_batch_ops: u16,
    stats_max_buckets: usize,
    allocator_arenas: usize,
    allocator_trim: bool,
    sqlite_cache_kb: usize,
    dynamic_scaling: bool,
    worker_threads: usize,
    max_blocking_threads: usize,
    thread_stack_kb: usize,
    tokio_event_interval: u32,
    tokio_global_queue_interval: u32,
    tcp_listen_backlog: u32,
    tcp_keepalive_secs: u32,
    udp_recv_buffer_kb: usize,
    udp_send_buffer_kb: usize,
    udp_session_idle_secs: u64,
    udp_channel_capacity: usize,
    fullcone_max_bindings: usize,
    dns_max_concurrent: usize,
    probe_concurrency: usize,
    tun_icmp_concurrency: usize,
    icmp_mux_pool_size: usize,
    icmp_mux_idle_secs: u64,
    adtp_conn_window_kb: usize,
    adtp_stream_window_kb: usize,
    adtp_fec_max_window: u8,
    adtp_replay_window: usize,
    adtp_slab_pool_kb: usize,
}

impl ProfileDefaults {
    fn for_profile(profile: PerfProfile) -> Self {
        match profile {
            PerfProfile::LowMem => Self {
                ip_matcher: ResolvedIpMatcher::BinarySearch,
                domain_matcher: ResolvedDomainMatcher::Compact,
                huge_pages: false,
                route_cache_min: 128,
                route_cache_max: 128,
                dns_answer_cache_min: 256,
                dns_answer_cache_max: 256,
                dns_message_cache_min: 512,
                dns_message_cache_max: 512,
                relay_buffer_kb: 16,
                splice_pipe_kb: 64,
                tun_tcp_buffer_kb: 16,
                stats_batch_kb: 32,
                stats_batch_ops: 16,
                stats_max_buckets: 256,
                allocator_arenas: 2,
                allocator_trim: true,
                sqlite_cache_kb: 128,
                dynamic_scaling: false,
                worker_threads: 2,
                max_blocking_threads: 8,
                thread_stack_kb: 1024,
                tokio_event_interval: 61,
                tokio_global_queue_interval: 31,
                tcp_listen_backlog: 128,
                tcp_keepalive_secs: 0,
                udp_recv_buffer_kb: 0,
                udp_send_buffer_kb: 0,
                udp_session_idle_secs: 30,
                udp_channel_capacity: 16,
                fullcone_max_bindings: 256,
                dns_max_concurrent: 128,
                probe_concurrency: 8,
                tun_icmp_concurrency: 32,
                icmp_mux_pool_size: 2,
                icmp_mux_idle_secs: 15,
                adtp_conn_window_kb: 1024,
                adtp_stream_window_kb: 256,
                adtp_fec_max_window: 16,
                adtp_replay_window: 512,
                adtp_slab_pool_kb: 512,
            },
            PerfProfile::LowCompute => Self {
                ip_matcher: ResolvedIpMatcher::BinarySearch,
                domain_matcher: ResolvedDomainMatcher::Compact,
                huge_pages: false,
                route_cache_min: 1024,
                route_cache_max: 1024,
                dns_answer_cache_min: 1024,
                dns_answer_cache_max: 1024,
                dns_message_cache_min: 2048,
                dns_message_cache_max: 2048,
                relay_buffer_kb: 32,
                splice_pipe_kb: 128,
                tun_tcp_buffer_kb: 32,
                stats_batch_kb: 128,
                stats_batch_ops: 64,
                stats_max_buckets: 512,
                allocator_arenas: 2,
                allocator_trim: true,
                sqlite_cache_kb: 256,
                dynamic_scaling: false,
                worker_threads: 2,
                max_blocking_threads: 16,
                thread_stack_kb: 2048,
                tokio_event_interval: 127,
                tokio_global_queue_interval: 61,
                tcp_listen_backlog: 256,
                tcp_keepalive_secs: 0,
                udp_recv_buffer_kb: 256,
                udp_send_buffer_kb: 256,
                udp_session_idle_secs: 60,
                udp_channel_capacity: 32,
                fullcone_max_bindings: 512,
                dns_max_concurrent: 256,
                probe_concurrency: 8,
                tun_icmp_concurrency: 64,
                icmp_mux_pool_size: 4,
                icmp_mux_idle_secs: 30,
                adtp_conn_window_kb: 1024,
                adtp_stream_window_kb: 256,
                adtp_fec_max_window: 16,
                adtp_replay_window: 512,
                adtp_slab_pool_kb: 512,
            },
            PerfProfile::ClientLite => Self {
                ip_matcher: ResolvedIpMatcher::BinarySearch,
                domain_matcher: ResolvedDomainMatcher::Compact,
                huge_pages: false,
                route_cache_min: 256,
                route_cache_max: 256,
                dns_answer_cache_min: 512,
                dns_answer_cache_max: 512,
                dns_message_cache_min: 1024,
                dns_message_cache_max: 1024,
                relay_buffer_kb: 32,
                splice_pipe_kb: 128,
                tun_tcp_buffer_kb: 32,
                stats_batch_kb: 64,
                stats_batch_ops: 32,
                stats_max_buckets: 512,
                allocator_arenas: 2,
                allocator_trim: true,
                sqlite_cache_kb: 256,
                dynamic_scaling: false,
                worker_threads: 2,
                max_blocking_threads: 16,
                thread_stack_kb: 2048,
                tokio_event_interval: 61,
                tokio_global_queue_interval: 31,
                tcp_listen_backlog: 256,
                tcp_keepalive_secs: 0,
                udp_recv_buffer_kb: 256,
                udp_send_buffer_kb: 256,
                udp_session_idle_secs: 60,
                udp_channel_capacity: 32,
                fullcone_max_bindings: 512,
                dns_max_concurrent: 256,
                probe_concurrency: 12,
                tun_icmp_concurrency: 64,
                icmp_mux_pool_size: 4,
                icmp_mux_idle_secs: 30,
                adtp_conn_window_kb: 1024,
                adtp_stream_window_kb: 256,
                adtp_fec_max_window: 16,
                adtp_replay_window: 512,
                adtp_slab_pool_kb: 512,
            },
            PerfProfile::Client => Self {
                ip_matcher: ResolvedIpMatcher::BinarySearch,
                domain_matcher: ResolvedDomainMatcher::Compact,
                huge_pages: false,
                route_cache_min: 512,
                route_cache_max: 512,
                dns_answer_cache_min: 1024,
                dns_answer_cache_max: 1024,
                dns_message_cache_min: 2048,
                dns_message_cache_max: 2048,
                relay_buffer_kb: 64,
                splice_pipe_kb: 256,
                tun_tcp_buffer_kb: 64,
                stats_batch_kb: 64,
                stats_batch_ops: 32,
                stats_max_buckets: 1024,
                allocator_arenas: 4,
                allocator_trim: true,
                sqlite_cache_kb: 256,
                dynamic_scaling: false,
                worker_threads: 0,
                max_blocking_threads: 32,
                thread_stack_kb: 4096,
                tokio_event_interval: 61,
                tokio_global_queue_interval: 31,
                tcp_listen_backlog: 1024,
                tcp_keepalive_secs: 0,
                udp_recv_buffer_kb: 512,
                udp_send_buffer_kb: 512,
                udp_session_idle_secs: 60,
                udp_channel_capacity: 64,
                fullcone_max_bindings: 2048,
                dns_max_concurrent: 1024,
                probe_concurrency: 16,
                tun_icmp_concurrency: 256,
                icmp_mux_pool_size: 8,
                icmp_mux_idle_secs: 30,
                adtp_conn_window_kb: 4096,
                adtp_stream_window_kb: 1024,
                adtp_fec_max_window: 32,
                adtp_replay_window: 2048,
                adtp_slab_pool_kb: 2048,
            },
            PerfProfile::ClientHeavy => Self {
                ip_matcher: ResolvedIpMatcher::Dir24_8,
                domain_matcher: ResolvedDomainMatcher::Fast,
                huge_pages: true,
                route_cache_min: 2048,
                route_cache_max: 2048,
                dns_answer_cache_min: 2048,
                dns_answer_cache_max: 2048,
                dns_message_cache_min: 4096,
                dns_message_cache_max: 4096,
                relay_buffer_kb: 128,
                splice_pipe_kb: 256,
                tun_tcp_buffer_kb: 128,
                stats_batch_kb: 128,
                stats_batch_ops: 48,
                stats_max_buckets: 2048,
                allocator_arenas: 4,
                allocator_trim: true,
                sqlite_cache_kb: 512,
                dynamic_scaling: false,
                worker_threads: 0,
                max_blocking_threads: 64,
                thread_stack_kb: 4096,
                tokio_event_interval: 31,
                tokio_global_queue_interval: 31,
                tcp_listen_backlog: 2048,
                tcp_keepalive_secs: 0,
                udp_recv_buffer_kb: 1024,
                udp_send_buffer_kb: 1024,
                udp_session_idle_secs: 60,
                udp_channel_capacity: 128,
                fullcone_max_bindings: 2048,
                dns_max_concurrent: 2048,
                probe_concurrency: 32,
                tun_icmp_concurrency: 512,
                icmp_mux_pool_size: 16,
                icmp_mux_idle_secs: 60,
                adtp_conn_window_kb: 16384,
                adtp_stream_window_kb: 4096,
                adtp_fec_max_window: 64,
                adtp_replay_window: 4096,
                adtp_slab_pool_kb: 8192,
            },
            PerfProfile::ServerLite => Self {
                ip_matcher: ResolvedIpMatcher::BinarySearch,
                domain_matcher: ResolvedDomainMatcher::Compact,
                huge_pages: false,
                route_cache_min: 0,
                route_cache_max: 0,
                dns_answer_cache_min: 512,
                dns_answer_cache_max: 512,
                dns_message_cache_min: 1024,
                dns_message_cache_max: 1024,
                relay_buffer_kb: 32,
                splice_pipe_kb: 128,
                tun_tcp_buffer_kb: 32,
                stats_batch_kb: 128,
                stats_batch_ops: 48,
                stats_max_buckets: 512,
                allocator_arenas: 4,
                allocator_trim: true,
                sqlite_cache_kb: 256,
                dynamic_scaling: false,
                worker_threads: 0,
                max_blocking_threads: 32,
                thread_stack_kb: 2048,
                tokio_event_interval: 61,
                tokio_global_queue_interval: 31,
                tcp_listen_backlog: 2048,
                tcp_keepalive_secs: 120,
                udp_recv_buffer_kb: 1024,
                udp_send_buffer_kb: 1024,
                udp_session_idle_secs: 60,
                udp_channel_capacity: 128,
                fullcone_max_bindings: 2048,
                dns_max_concurrent: 1024,
                probe_concurrency: 16,
                tun_icmp_concurrency: 256,
                icmp_mux_pool_size: 8,
                icmp_mux_idle_secs: 30,
                adtp_conn_window_kb: 1024,
                adtp_stream_window_kb: 256,
                adtp_fec_max_window: 16,
                adtp_replay_window: 512,
                adtp_slab_pool_kb: 512,
            },
            PerfProfile::Server => Self {
                ip_matcher: ResolvedIpMatcher::Dir24_8,
                domain_matcher: ResolvedDomainMatcher::Fast,
                huge_pages: true,
                route_cache_min: 0,
                route_cache_max: 0,
                dns_answer_cache_min: 4096,
                dns_answer_cache_max: 4096,
                dns_message_cache_min: 8192,
                dns_message_cache_max: 8192,
                relay_buffer_kb: 64,
                splice_pipe_kb: 128,
                tun_tcp_buffer_kb: 64,
                stats_batch_kb: 256,
                stats_batch_ops: 64,
                stats_max_buckets: 2048,
                allocator_arenas: 8,
                allocator_trim: false,
                sqlite_cache_kb: 512,
                dynamic_scaling: false,
                worker_threads: 0,
                max_blocking_threads: 128,
                thread_stack_kb: 4096,
                tokio_event_interval: 61,
                tokio_global_queue_interval: 31,
                tcp_listen_backlog: 4096,
                tcp_keepalive_secs: 60,
                udp_recv_buffer_kb: 2048,
                udp_send_buffer_kb: 2048,
                udp_session_idle_secs: 60,
                udp_channel_capacity: 256,
                fullcone_max_bindings: 4096,
                dns_max_concurrent: 4096,
                probe_concurrency: 32,
                tun_icmp_concurrency: 512,
                icmp_mux_pool_size: 16,
                icmp_mux_idle_secs: 60,
                adtp_conn_window_kb: 4096,
                adtp_stream_window_kb: 1024,
                adtp_fec_max_window: 32,
                adtp_replay_window: 2048,
                adtp_slab_pool_kb: 2048,
            },
            PerfProfile::ServerHeavy => Self {
                ip_matcher: ResolvedIpMatcher::Dir24_8,
                domain_matcher: ResolvedDomainMatcher::Fast,
                huge_pages: true,
                route_cache_min: 0,
                route_cache_max: 0,
                dns_answer_cache_min: 16384,
                dns_answer_cache_max: 16384,
                dns_message_cache_min: 32768,
                dns_message_cache_max: 32768,
                relay_buffer_kb: 32,
                splice_pipe_kb: 128,
                tun_tcp_buffer_kb: 64,
                stats_batch_kb: 512,
                stats_batch_ops: 128,
                stats_max_buckets: 4096,
                allocator_arenas: 0,
                allocator_trim: false,
                sqlite_cache_kb: 1024,
                dynamic_scaling: false,
                worker_threads: 0,
                max_blocking_threads: 256,
                thread_stack_kb: 4096,
                tokio_event_interval: 31,
                tokio_global_queue_interval: 15,
                tcp_listen_backlog: 8192,
                tcp_keepalive_secs: 60,
                udp_recv_buffer_kb: 4096,
                udp_send_buffer_kb: 4096,
                udp_session_idle_secs: 60,
                udp_channel_capacity: 512,
                fullcone_max_bindings: 8192,
                dns_max_concurrent: 8192,
                probe_concurrency: 32,
                tun_icmp_concurrency: 512,
                icmp_mux_pool_size: 16,
                icmp_mux_idle_secs: 60,
                adtp_conn_window_kb: 16384,
                adtp_stream_window_kb: 4096,
                adtp_fec_max_window: 64,
                adtp_replay_window: 4096,
                adtp_slab_pool_kb: 8192,
            },
            PerfProfile::MaxThroughput => Self {
                ip_matcher: ResolvedIpMatcher::Dir24_8,
                domain_matcher: ResolvedDomainMatcher::Fast,
                huge_pages: true,
                route_cache_min: 1024,
                route_cache_max: 1024,
                dns_answer_cache_min: 4096,
                dns_answer_cache_max: 4096,
                dns_message_cache_min: 8192,
                dns_message_cache_max: 8192,
                relay_buffer_kb: 128,
                splice_pipe_kb: 256,
                tun_tcp_buffer_kb: 128,
                stats_batch_kb: 256,
                stats_batch_ops: 64,
                stats_max_buckets: 2048,
                allocator_arenas: 8,
                allocator_trim: false,
                sqlite_cache_kb: 1024,
                dynamic_scaling: false,
                worker_threads: 0,
                max_blocking_threads: 256,
                thread_stack_kb: 4096,
                tokio_event_interval: 31,
                tokio_global_queue_interval: 15,
                tcp_listen_backlog: 8192,
                tcp_keepalive_secs: 0,
                udp_recv_buffer_kb: 4096,
                udp_send_buffer_kb: 4096,
                udp_session_idle_secs: 120,
                udp_channel_capacity: 512,
                fullcone_max_bindings: 8192,
                dns_max_concurrent: 8192,
                probe_concurrency: 32,
                tun_icmp_concurrency: 512,
                icmp_mux_pool_size: 16,
                icmp_mux_idle_secs: 60,
                adtp_conn_window_kb: 16384,
                adtp_stream_window_kb: 4096,
                adtp_fec_max_window: 64,
                adtp_replay_window: 4096,
                adtp_slab_pool_kb: 8192,
            },
            PerfProfile::Dynamic => Self {
                ip_matcher: ResolvedIpMatcher::BinarySearch,
                domain_matcher: ResolvedDomainMatcher::Compact,
                huge_pages: false,
                route_cache_min: 64,
                route_cache_max: 4096,
                dns_answer_cache_min: 256,
                dns_answer_cache_max: 8192,
                dns_message_cache_min: 512,
                dns_message_cache_max: 16384,
                relay_buffer_kb: 64,
                splice_pipe_kb: 256,
                tun_tcp_buffer_kb: 64,
                stats_batch_kb: 64,
                stats_batch_ops: 32,
                stats_max_buckets: 2048,
                allocator_arenas: 4,
                allocator_trim: true,
                sqlite_cache_kb: 256,
                dynamic_scaling: true,
                worker_threads: 0,
                max_blocking_threads: 64,
                thread_stack_kb: 4096,
                tokio_event_interval: 61,
                tokio_global_queue_interval: 31,
                tcp_listen_backlog: 1024,
                tcp_keepalive_secs: 0,
                udp_recv_buffer_kb: 512,
                udp_send_buffer_kb: 512,
                udp_session_idle_secs: 60,
                udp_channel_capacity: 64,
                fullcone_max_bindings: 2048,
                dns_max_concurrent: 1024,
                probe_concurrency: 16,
                tun_icmp_concurrency: 256,
                icmp_mux_pool_size: 8,
                icmp_mux_idle_secs: 30,
                adtp_conn_window_kb: 4096,
                adtp_stream_window_kb: 1024,
                adtp_fec_max_window: 32,
                adtp_replay_window: 2048,
                adtp_slab_pool_kb: 2048,
            },
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use std::path::Path;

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
        assert_eq!(r.splice_pipe_bytes, 256 * 1024);
        assert_eq!(r.tun_tcp_buffer_bytes, 64 * 1024);
        assert_eq!(r.dir24_8_min_ranges, 64);
        assert!(!r.huge_pages);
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
            (r.allocator_arenas, r.allocator_trim, r.sqlite_cache_kb),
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
        assert!(r.tcp_splice);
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
                r.tun_icmp_concurrency,
                r.icmp_mux_pool_size,
                r.icmp_mux_idle_secs
            ),
            (1024, 16, 256, 8, 30)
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
        assert_eq!(rl.splice_pipe_bytes, 64 * 1024);
        assert_eq!(rl.tun_tcp_buffer_bytes, 16 * 1024);
        assert!(!rl.huge_pages);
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
            (rl.allocator_arenas, rl.allocator_trim, rl.sqlite_cache_kb),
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
        assert_eq!(rm.splice_pipe_bytes, 256 * 1024);
        assert_eq!(rm.tun_tcp_buffer_bytes, 128 * 1024);
        assert!(rm.huge_pages);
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
            (rm.allocator_arenas, rm.allocator_trim, rm.sqlite_cache_kb),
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
    fn perf_all_ten_profiles_and_aliases() {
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
                (64, 256, 64),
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
                (128, 256, 128),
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
                (128, 256, 128),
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
                (64, 256, 64),
                (64, 32, 2048),
                (4, true, 256),
                true,
            ),
        ];

        for (
            name,
            expected,
            ip,
            domain,
            huge,
            route,
            dns_ans,
            dns_msg,
            bufs,
            stats,
            alloc,
            dynamic,
        ) in cases
        {
            let cfg = parse_with_perf(&format!("perf:\n  profile: {name}\n")).unwrap();
            let r = cfg.perf.resolve_with_simd(true);
            assert_eq!(r.profile, expected, "profile {name}");
            assert_eq!(r.ip_matcher, ip, "ip_matcher {name}");
            assert_eq!(r.domain_matcher, domain, "domain_matcher {name}");
            assert_eq!(r.huge_pages, huge, "huge_pages {name}");
            assert_eq!((r.route_cache_min, r.route_cache_max), route, "route {name}");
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
                    r.splice_pipe_bytes / 1024,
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
                (r.allocator_arenas, r.allocator_trim, r.sqlite_cache_kb),
                alloc,
                "alloc {name}"
            );
            assert_eq!(r.dynamic_scaling, dynamic, "dynamic {name}");
        }

        for (alias, expected) in [
            ("low-memory", PerfProfile::LowMem),
            ("balanced", PerfProfile::Client),
            ("max-throughout", PerfProfile::MaxThroughput),
        ] {
            let cfg = parse_with_perf(&format!("perf:\n  profile: {alias}\n")).unwrap();
            assert_eq!(cfg.perf.profile, expected, "alias {alias}");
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
  relay-buffer-kb: 4
  splice-pipe-kb: 1024
  tun-tcp-buffer-kb: 256
  dir24-8-min-ranges: 128
  huge-pages: true
  route-cache-size: 2048
  route-cache-ttl-secs: 600
  dns-answer-cache-size: 4096
  dns-message-cache-size: 8192
  stats-batch-kb: 512
  stats-batch-ops: 256
  stats-max-buckets: 4096
  allocator-arenas: 0
  allocator-trim: false
  sqlite-cache-kb: 2048
  dynamic-scaling: false
  dynamic-shrink-idle-secs: 60
  dynamic-tick-secs: 15
  worker-threads: 6
  max-blocking-threads: 96
  thread-stack-kb: 2048
  tokio-event-interval: 45
  tokio-global-queue-interval: 21
  tcp-splice: false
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
  icmp-mux-pool-size: 12
  icmp-mux-idle-secs: 90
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
        assert_eq!(rc.splice_pipe_bytes, 1024 * 1024);
        assert_eq!(rc.tun_tcp_buffer_bytes, 256 * 1024);
        assert_eq!(rc.dir24_8_min_ranges, 128);
        assert!(rc.huge_pages);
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
            (rc.allocator_arenas, rc.allocator_trim, rc.sqlite_cache_kb),
            (0, false, 2048)
        );
        assert!(!rc.dynamic_scaling);
        assert_eq!((rc.dynamic_shrink_idle_secs, rc.dynamic_tick_secs), (60, 15));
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
        assert!(!rc.tcp_splice);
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
                rc.tun_icmp_concurrency,
                rc.icmp_mux_pool_size,
                rc.icmp_mux_idle_secs
            ),
            (2048, 48, 128, 12, 90)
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
        let clamped = parse_with_perf(
            "perf:\n  profile: client\n  adtp-conn-window-kb: 256\n",
        )
        .unwrap();
        let rcl = clamped.perf.resolve_with_simd(true);
        assert_eq!(rcl.adtp_conn_window_bytes, 256 * 1024);
        assert_eq!(rcl.adtp_stream_window_bytes, 256 * 1024);

        for bad in [
            "perf:\n  relay-buffer-kb: 3",
            "perf:\n  relay-buffer-kb: 1025",
            "perf:\n  splice-pipe-kb: 15",
            "perf:\n  splice-pipe-kb: 1025",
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
            "perf:\n  allocator-arenas: 129",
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
            "perf:\n  icmp-mux-pool-size: 129",
            "perf:\n  icmp-mux-idle-secs: 4",
            "perf:\n  icmp-mux-idle-secs: 601",
            "perf:\n  adtp-conn-window-kb: 63",
            "perf:\n  adtp-stream-window-kb: 15",
            "perf:\n  adtp-conn-window-kb: 512\n  adtp-stream-window-kb: 1024",
            "perf:\n  adtp-fec-max-window: 0",
            "perf:\n  adtp-fec-max-window: 65",
            "perf:\n  adtp-replay-window: 63",
            "perf:\n  adtp-slab-pool-kb: 65537",
            "perf:\n  unknown-field: true",
            "perf:\n  profile: turbo",
        ] {
            assert!(
                parse_with_perf(bad).is_err(),
                "invalid perf config must fail: {bad}"
            );
        }
    }
}
