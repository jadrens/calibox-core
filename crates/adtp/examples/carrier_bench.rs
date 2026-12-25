//! Compares the UDP carriers on loopback: CPU time per packet of the carrier alone, then the
//! throughput and CPU time of one ADTP stream. `carrier_bench [rounds] [MiB per stream]`

use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use bytes::Bytes;
use calibox_adtp::carrier::bind_carrier_with_context;
use calibox_adtp::{
    AdtpClientPool, AdtpListener, AdtpMode, CarrierKind, CarrierOptions, ClientConfig,
    PacketCarrier, ServerConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CARRIERS: [(&str, CarrierKind); 2] = [
    ("adtp-udp", CarrierKind::Udp),
    ("adtp-udp-obfs", CarrierKind::UdpObfs),
];
const BATCH: usize = 16;

/// CPU seconds of this process, in user space and in the kernel.
fn cpu() -> f64 {
    // SAFETY: getrusage fills the zeroed struct.
    let usage = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
        usage
    };
    let secs = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    secs(usage.ru_utime) + secs(usage.ru_stime)
}

fn password(kind: CarrierKind) -> Option<String> {
    (kind == CarrierKind::UdpObfs).then(|| "benchmark password".to_owned())
}

async fn bind(kind: CarrierKind) -> Result<Arc<dyn PacketCarrier>> {
    let opts = CarrierOptions {
        obfs_password: password(kind),
        ..Default::default()
    };
    let addr = "127.0.0.1:0".parse()?;
    Ok(bind_carrier_with_context(kind, addr, false, None, &opts).await?)
}

/// Nanoseconds of CPU time to send and receive one packet. A batch is received before the next
/// one is sent, so nothing is lost.
async fn packets(kind: CarrierKind, size: usize, batch: usize) -> Result<f64> {
    const PACKETS: usize = 200_000;
    let (tx, rx) = (bind(kind).await?, bind(kind).await?);
    let dst = rx.local_addr()?;
    let data = vec![0x5a; size * batch];
    let mut buf = vec![0; 65_535];
    let start = cpu();
    for _ in 0..PACKETS / batch {
        let mut sent = 0;
        if batch > 1 {
            sent = tx
                .try_send_segments_count(dst, &data, size as u16)
                .unwrap_or(0);
        }
        for _ in sent..batch {
            tx.send_inner(dst, &data[..size]).await?;
        }
        let mut got = 0;
        while got < batch {
            let first: Bytes = rx.recv_packet_bytes(&mut buf).await?.0;
            assert_eq!(first.len(), size);
            got += 1;
            while rx.try_recv_packet_bytes().is_some() {
                got += 1;
            }
        }
    }
    Ok((cpu() - start) * 1e9 / PACKETS as f64)
}

/// Mbit/s and CPU seconds per GiB of one stream, both ends together.
async fn stream(kind: CarrierKind, mode: AdtpMode, mib: usize) -> Result<(f64, f64)> {
    let listener = AdtpListener::bind(ServerConfig {
        listen_addr: "127.0.0.1:0".parse()?,
        carrier: kind,
        obfs_password: password(kind),
        mode,
        ..Default::default()
    })
    .await?;
    let pool = AdtpClientPool::new(ClientConfig {
        server_addr: listener.local_addr(),
        carrier: kind,
        obfs_password: password(kind),
        mode,
        ..Default::default()
    })?;
    let conn = pool.connect().await?;
    let remote = listener.accept().await?;
    let (start, busy) = (Instant::now(), cpu());
    let sink = tokio::spawn(async move {
        let mut stream = remote.accept_stream().await?;
        let (mut buf, mut total) = (vec![0; 256 * 1024], 0u64);
        loop {
            match stream.read(&mut buf).await? {
                0 => break,
                n => total += n as u64,
            }
        }
        stream.write_u64(total).await?;
        stream.shutdown().await?;
        remote.closed().await;
        anyhow::Ok(())
    });
    let mut out = conn.open_stream().await?;
    let chunk = vec![0x5a; 1 << 20];
    for _ in 0..mib {
        out.write_all(&chunk).await?;
    }
    out.shutdown().await?;
    assert_eq!(out.read_u64().await?, (mib << 20) as u64);
    let (secs, busy) = (start.elapsed().as_secs_f64(), cpu() - busy);
    conn.close(0, "done");
    sink.await??;
    let bytes = (mib << 20) as f64;
    Ok((bytes * 8.0 / 1e6 / secs, busy * f64::from(1 << 30) / bytes))
}

fn show(name: &str, unit: &str, mut values: Vec<f64>) {
    values.sort_by(f64::total_cmp);
    println!(
        "{name:<34} {:>9.2} {unit:<9} (min {:.2}, max {:.2})",
        values[values.len() / 2],
        values[0],
        values[values.len() - 1],
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1).map(|v| v.parse::<usize>());
    let rounds = args.next().transpose()?.unwrap_or(11).max(1);
    let mib = args.next().transpose()?.unwrap_or(256).max(1);
    println!("median of {rounds} alternating rounds");
    for (size, batch) in [(64, 1), (1400, 1), (1400, BATCH)] {
        let mut results = CARRIERS.map(|_| Vec::new());
        for round in 0..rounds {
            for i in 0..CARRIERS.len() {
                let i = (i + round) % CARRIERS.len();
                results[i].push(packets(CARRIERS[i].1, size, batch).await?);
            }
        }
        for ((name, _), values) in CARRIERS.iter().zip(results) {
            show(&format!("{name} {batch} x {size}B"), "ns/packet", values);
        }
    }
    for mode in [AdtpMode::Fec, AdtpMode::Retransmit] {
        let mut results = CARRIERS.map(|_| (Vec::new(), Vec::new()));
        for round in 0..rounds {
            for i in 0..CARRIERS.len() {
                let i = (i + round) % CARRIERS.len();
                let (mbps, busy) = stream(CARRIERS[i].1, mode, mib).await?;
                results[i].0.push(mbps);
                results[i].1.push(busy);
            }
        }
        for ((name, _), (mbps, busy)) in CARRIERS.iter().zip(results) {
            show(&format!("{name} {mode:?}"), "Mbit/s", mbps);
            show(&format!("{name} {mode:?}"), "CPU s/GiB", busy);
        }
    }
    Ok(())
}
