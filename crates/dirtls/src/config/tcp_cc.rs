use anyhow::Result;
use calibox_transport::net::{TcpCongestion, TcpCongestionConfig};

/// DirTLS defaults to BBR (eBPF first, warm start on). Plain reality-vision
/// keeps the system default unless configured.
pub(super) fn tcp_congestion(
    cfg: Option<TcpCongestionConfig>,
    with_splice: bool,
) -> Result<Option<TcpCongestion>> {
    match cfg.or_else(|| with_splice.then(TcpCongestionConfig::default)) {
        Some(cfg) => cfg.resolve(),
        None => Ok(None),
    }
}
