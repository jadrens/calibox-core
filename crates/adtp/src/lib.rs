//! `calibox-adtp` — ADTP v1 (Adaptive Datagram Transport Protocol) transport crate.
//!
//! Architecture:
//! - Unified 10-byte Base Header (`ver:u4 | pkt_type:u3 | ext:u1`, `flags:u6 | chk2:u2`, `cid:u32`, `pn:u32`)
//!   with 2-bit ingress checksum (`chk2`) and optional `len:u16 | type:u16 | data[len]` extension TLVs
//! - `cid & 1` dual dedicated modes:
//!   - **FEC Mode (`cid & 1 == 0`, default)**: drops BBR completely, driven by 2D `UtilityOptimizer`
//!     with continuous `dial ∈ [-100, 100]` (with mandatory zero-loss suppression), unified 3-in-1
//!     `FEC_ACK`, `FEC_REPAIR`, `DIAL_UPDATE`, and conservative stream ARQ fallback
//!   - **Retransmit Mode (`cid & 1 == 1`, explicit)**: zero FEC memory allocation, minimal `RETX_ACK`,
//!     zero `T_fec_grace`, driven by RACK-TLP + `BBRv3` / `Copa`
//! - Default `cipher: none` (0B tag) with optional PSK BLAKE3 MAC handshake auth, plus explicit AEAD options
//! - `AdtpClientPool`, `AdtpListener`, `AdtpStream` (`AsyncRead + AsyncWrite + Send + Unpin`),
//!   DPLPMTUD (`PING + PADDING`), and dedicated outer transport variants (`adtp-udp`, `adtp-udp-obfs`, `adtp-udp-quic`, `adtp-ftcp-driver`, `adtp-ftcp-tun`, `adtp-ftcp-raw`)

pub mod arq;
pub mod carrier;
pub mod cc;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod dgram_mux;
pub mod early;
pub mod engine;
pub mod error;
pub mod fec;
pub mod gf256;
pub mod ml_residual;
pub mod mux;
pub mod optimizer;
pub mod recovery_model;
mod retx_ml;
pub mod wire;

pub use carrier::{PacketCarrier, bind_carrier};
pub use config::{
    AdtpMode, AdtpPerf, CarrierKind, CarrierOptions, CcAlgo, CipherSuite, ClientConfig,
    CongestionConfig, DriverType, EbpfObject, FecConfig, FecPolicy, HopPorts, MtuConfig,
    PerfProfile, ServerConfig, SimdMode, Startup, StartupOverrides, TunIpCidr,
};
pub use crypto::{ADTP_SHORT_VER, ADTP_VERSION, ADTP_VERSION_NEGOTIATION, BASE_HDR_LEN};
pub use early::EarlyGate;
pub use engine::{
    AdtpClientPool, AdtpClientPool as ClientPool, AdtpConnection, AdtpListener,
    AdtpListener as Listener, CarrierFactory, ConnectionStats,
};
pub use error::{AdtpError, Result};
pub use mux::AdtpStream;
pub use optimizer::{
    DEFAULT_PATH_CACHE_CAPACITY, DEFAULT_PATH_CACHE_TTL_SECS, OptimizerDecision, PathProfile,
    PathProfileCache, UtilityObservation, UtilityOptimizer, UtilityWeights, analytic_redundancy,
    evaluate_utility, target_failure_prob,
};
