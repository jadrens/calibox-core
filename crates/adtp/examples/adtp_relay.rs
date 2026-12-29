//! Minimal TCP-over-ADTP relay for path measurements: the real protocol on real sockets, with a
//! proxied TCP source and sink, but without the rest of calibox-core. Builds in seconds.
//!
//!   adtp_relay server LISTEN_UDP TARGET_TCP [JSON]
//!   adtp_relay client LISTEN_TCP SERVER_UDP [JSON]
//!
//! JSON holds transport options in config-file spelling, e.g. '{"mode":"retransmit"}'.
//! ADTP_RELAY_TRACE=1 prints the sender's state to stderr every 100 ms.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use calibox_adtp::{AdtpClientPool, AdtpConnection, AdtpListener, ClientConfig, ServerConfig};
use tokio::io::copy_bidirectional_with_sizes;
use tokio::net::{TcpListener, TcpStream};

const COPY_BUF: usize = 64 * 1024;

fn trace(conn: &AdtpConnection) {
    if std::env::var_os("ADTP_RELAY_TRACE").is_none() {
        return;
    }
    let conn = conn.clone();
    tokio::spawn(async move {
        let start = tokio::time::Instant::now();
        while !conn.is_closed() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let s = conn.stats();
            eprintln!(
                "{:.1} pace={:.1}Mbps cwnd={} srtt={:.1} min={:.1} y={:.3} sent={} retx={} rec={}",
                start.elapsed().as_secs_f64(),
                s.pacing_rate_bps as f64 * 8e-6,
                s.cwnd_bytes,
                s.srtt_us as f64 / 1e3,
                s.min_rtt_us as f64 / 1e3,
                f64::from(s.fec_redundancy_bps) / 1e4,
                s.packets_sent,
                s.retransmissions,
                s.fec_recovered,
            );
        }
    });
}

#[tokio::main]
async fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 3 {
        bail!("usage: adtp_relay server|client LISTEN PEER [JSON]");
    }
    let json = a.get(3).map_or("{}", String::as_str);
    let listen: SocketAddr = a[1].parse().context("listen address")?;
    let peer: SocketAddr = a[2].parse().context("peer address")?;
    match a[0].as_str() {
        "server" => {
            let mut cfg: ServerConfig = serde_json::from_str(json)?;
            cfg.listen_addr = listen;
            let l = AdtpListener::bind(cfg).await?;
            loop {
                let conn = l.accept().await?;
                trace(&conn);
                tokio::spawn(async move {
                    while let Ok(mut s) = conn.accept_stream().await {
                        tokio::spawn(async move {
                            let mut t = TcpStream::connect(peer).await?;
                            t.set_nodelay(true)?;
                            copy_bidirectional_with_sizes(&mut s, &mut t, COPY_BUF, COPY_BUF).await
                        });
                    }
                });
            }
        }
        "client" => {
            let mut cfg: ClientConfig = serde_json::from_str(json)?;
            cfg.server_addr = peer;
            let pool = AdtpClientPool::new(cfg)?;
            let l = TcpListener::bind(listen).await?;
            loop {
                let (mut t, _) = l.accept().await?;
                t.set_nodelay(true)?;
                let mut s = pool.open_stream().await?;
                tokio::spawn(async move {
                    copy_bidirectional_with_sizes(&mut t, &mut s, COPY_BUF, COPY_BUF).await
                });
            }
        }
        other => bail!("unknown role {other}"),
    }
}
