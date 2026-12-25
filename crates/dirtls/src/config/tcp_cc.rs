use anyhow::Result;
use calibox_transport::net::{Congestion, TcpCongestionConfig};

/// DirTLS defaults to BBR (eBPF first, warm start on). Plain reality-vision
/// keeps the system default unless configured.
pub(super) fn tcp_congestion(
    cfg: Option<TcpCongestionConfig>,
    with_splice: bool,
) -> Result<Option<Congestion>> {
    let cfg = cfg.or_else(|| with_splice.then(TcpCongestionConfig::default));
    let algorithm = cfg.map(TcpCongestionConfig::resolve).transpose()?.flatten();
    Ok(algorithm.map(Congestion::new))
}
