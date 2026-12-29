//! Drives ADTP's own API over a real network path and prints the connection's counters.
//!
//! `tools/adtp_pathbench` runs it inside an emulated path. calibox carries UDP inside
//! reliable streams, so this is the only way to see what FEC does for plain datagrams, and
//! what the congestion controller believes during a download.
//!
//! ```text
//! adtp_path_probe server ADDR CONFIG_JSON
//! adtp_path_probe client ADDR CONFIG_JSON dgram PPS SIZE SECS
//! adtp_path_probe client ADDR CONFIG_JSON bulk SECS
//! ```
//!
//! Lines on stdout: `READY`, `D seq delay_us` for each datagram the server gets, and `S t_ns`
//! followed by the fields of `sample` for the sending end, every 50 ms.

use std::io::{BufWriter, Stdout, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use calibox_adtp::{AdtpClientPool, AdtpConnection, AdtpListener, ClientConfig, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Out = Arc<Mutex<BufWriter<Stdout>>>;

/// CLOCK_MONOTONIC, comparable between processes.
fn mono_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec for the call to fill in.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn sample(conn: &AdtpConnection, out: &Out) {
    let s = conn.stats();
    let mut o = out.lock().unwrap();
    let _ = writeln!(
        o,
        "S {} {} {} {:.3} {:.3} {} {} {} {} {} {} {}",
        mono_ns(),
        s.pacing_rate_bps,
        s.cwnd_bytes,
        s.bandwidth_bps as f64,
        f64::from(s.fec_redundancy_bps) / 1e4,
        s.fec_redundancy_bps,
        s.srtt_us,
        s.min_rtt_us,
        s.packets_sent,
        s.retransmissions,
        s.fec_recovered,
        s.fec_recovered_peer,
    );
    let _ = o.flush();
}

async fn sampler(conn: AdtpConnection, out: Out) {
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    while !conn.is_closed() {
        tick.tick().await;
        sample(&conn, &out);
    }
}

async fn serve(conn: AdtpConnection, out: Out) {
    let datagrams = async {
        while let Ok(d) = conn.recv_datagram().await {
            if d.len() >= 16 {
                let seq = u64::from_be_bytes(d[..8].try_into().unwrap());
                let sent = u64::from_be_bytes(d[8..16].try_into().unwrap());
                let us = mono_ns().saturating_sub(sent) / 1000;
                let _ = writeln!(out.lock().unwrap(), "D {seq} {us}");
            }
        }
    };
    let streams = async {
        while let Ok(mut s) = conn.accept_stream().await {
            tokio::spawn(sampler(conn.clone(), out.clone()));
            tokio::spawn(async move {
                let mut go = [0u8; 1];
                if s.read_exact(&mut go).await.is_ok() {
                    let chunk = vec![0xA5u8; 128 * 1024];
                    while s.write_all(&chunk).await.is_ok() {}
                }
            });
        }
    };
    tokio::join!(datagrams, streams);
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).context("missing argument");
    let num = |i: usize| -> Result<f64> { Ok(arg(i)?.parse()?) };
    let addr = arg(1)?.parse()?;
    let out: Out = Arc::new(Mutex::new(BufWriter::new(std::io::stdout())));

    if arg(0)? == "server" {
        let mut cfg: ServerConfig = serde_json::from_str(arg(2)?)?;
        cfg.listen_addr = addr;
        let listener = AdtpListener::bind(cfg).await?;
        writeln!(out.lock().unwrap(), "READY")?;
        let flusher = out.clone();
        tokio::spawn(async move {
            loop {
                let _ = flusher.lock().unwrap().flush();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        loop {
            tokio::spawn(serve(listener.accept().await?, out.clone()));
        }
    }

    let mut cfg: ClientConfig = serde_json::from_str(arg(2)?)?;
    cfg.server_addr = addr;
    let conn = AdtpClientPool::new(cfg)?.connect().await?;
    match arg(3)? {
        "dgram" => {
            let (pps, size, secs) = (num(4)?, num(5)? as usize, num(6)?);
            let task = tokio::spawn(sampler(conn.clone(), out.clone()));
            let mut payload = vec![0x5Au8; size.max(16)];
            let start = tokio::time::Instant::now();
            let begin = mono_ns();
            let n = (pps * secs) as u64;
            for seq in 0..n {
                tokio::time::sleep_until(start + Duration::from_secs_f64(seq as f64 / pps)).await;
                payload[..8].copy_from_slice(&seq.to_be_bytes());
                payload[8..16].copy_from_slice(&mono_ns().to_be_bytes());
                conn.send_datagram(Bytes::copy_from_slice(&payload))?;
            }
            let end = mono_ns();
            tokio::time::sleep(Duration::from_secs(2)).await;
            task.abort();
            writeln!(out.lock().unwrap(), "SENT {begin} {end} {n}")?;
        }
        "bulk" => {
            let mut s = conn.open_stream().await?;
            let begin = mono_ns();
            s.write_all(&[1]).await?;
            let until = tokio::time::Instant::now() + Duration::from_secs_f64(num(4)?);
            let mut buf = vec![0u8; 256 * 1024];
            let mut got = 0u64;
            let mut next = begin;
            while let Ok(r) = tokio::time::timeout_at(until, s.read(&mut buf)).await {
                got += r? as u64;
                let now = mono_ns();
                if now >= next {
                    writeln!(out.lock().unwrap(), "G {now} {got}")?;
                    next = now + 50_000_000;
                }
            }
            writeln!(out.lock().unwrap(), "SENT {begin} {} {got}", mono_ns())?;
        }
        other => bail!("unknown mode {other}"),
    }
    out.lock().unwrap().flush()?;
    conn.close(0, "done");
    tokio::time::sleep(Duration::from_millis(50)).await;
    Ok(())
}
