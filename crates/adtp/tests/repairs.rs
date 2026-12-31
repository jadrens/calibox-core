//! Repairs for datagrams: they have to cover what a path loses, without filling it.

mod net;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use calibox_adtp::{AdtpClientPool, AdtpListener, AdtpMode, CipherSuite};
use net::{Net, SERVER, configs};
use tokio::time::Instant;

const SIZE: usize = 1100;
const FEC_REPAIR: u8 = 1 << 6;

struct Path {
    mbps: f64,
    one_way: Duration,
    loss: f64,
    /// Comes on top after a second, for reasons that have nothing to do with the flow.
    detour: Duration,
}

struct Outcome {
    sent: usize,
    /// When each datagram that arrived was sent, and how long it took.
    arrived: Vec<(Duration, Duration)>,
    data: u64,
    repairs: u64,
}

impl Outcome {
    fn share_since(&self, start: Duration, limit: Duration, seconds: u64) -> f64 {
        let in_time = |a: &&(Duration, Duration)| a.0 >= start && a.1 <= limit;
        let sent = self.sent as f64 * (1.0 - start.as_secs_f64() / seconds as f64);
        self.arrived.iter().filter(in_time).count() as f64 / sent
    }
}

/// Send `mbps` of datagrams, some every `tick`, over a bottleneck with a queue of a round trip.
async fn send(path: Path, mbps: f64, tick: Duration, seconds: u64) -> Outcome {
    let server = SERVER.parse().unwrap();
    let net = Net::new(path.one_way);
    let start = Instant::now();
    let (data, repairs) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (data_sent, repairs_sent) = (data.clone(), repairs.clone());
    let queue = (path.one_way * 2).max(Duration::from_millis(20));
    let mut free_at = start;
    let mut random = 88_172_645_463_325_252u64;
    net.set_rule(move |_, dst, packet| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        let lost = (random >> 11) as f64 / ((1u64 << 53) as f64) < path.loss;
        if dst != server {
            return (!lost).then_some(Duration::ZERO);
        }
        let bytes = packet.len() as u64 + 28;
        let kind = if packet[1] & FEC_REPAIR == 0 {
            &data_sent
        } else {
            &repairs_sent
        };
        kind.fetch_add(bytes, Ordering::Relaxed);
        let now = Instant::now();
        free_at = free_at.max(now);
        if free_at - now > queue {
            return None;
        }
        free_at += Duration::from_secs_f64(bytes as f64 * 8e-6 / path.mbps);
        let later = now - start > Duration::from_secs(1);
        let detour = if later { path.detour } else { Duration::ZERO };
        (!lost).then_some(free_at - now + detour)
    });

    let (server_config, client_config) = configs(AdtpMode::Fec, CipherSuite::Aes128Gcm, true);
    let listener = AdtpListener::with_carrier(server_config, net.bind(server)).unwrap();
    let pool = AdtpClientPool::with_carrier_factory(client_config, net.factory()).unwrap();
    let conn = pool.connect().await.unwrap();
    let remote = listener.accept().await.unwrap();
    let start = Instant::now();
    let receiver = tokio::spawn(async move {
        let mut arrived = Vec::new();
        let wait = Duration::from_secs(3);
        while let Ok(Ok(datagram)) = tokio::time::timeout(wait, remote.recv_datagram()).await {
            let sent = u64::from_be_bytes(datagram[..8].try_into().unwrap());
            let sent = Duration::from_micros(sent);
            arrived.push((sent, start.elapsed() - sent));
        }
        arrived
    });
    let (mut sent, mut due) = (0, 0.0);
    while start.elapsed() < Duration::from_secs(seconds) {
        due += mbps * 1e6 / 8.0 / SIZE as f64 * tick.as_secs_f64();
        while (sent as f64) < due {
            let mut datagram = vec![0; SIZE];
            let now = start.elapsed().as_micros() as u64;
            datagram[..8].copy_from_slice(&now.to_be_bytes());
            conn.send_datagram(Bytes::from(datagram)).unwrap();
            sent += 1;
        }
        tokio::time::sleep(tick).await;
    }
    Outcome {
        sent,
        arrived: receiver.await.unwrap(),
        data: data.load(Ordering::Relaxed),
        repairs: repairs.load(Ordering::Relaxed),
    }
}

#[tokio::test(start_paused = true)]
async fn repairs_do_not_fill_a_slow_link() {
    for (link, one_way, mbps, tick) in [
        (2.0, 50, 1.5, 1),
        (2.0, 50, 1.5, 20),
        (3.0, 50, 2.7, 20),
        (10.0, 5, 9.0, 20),
    ] {
        let one_way = Duration::from_millis(one_way);
        let path = Path {
            mbps: link,
            one_way,
            loss: 0.0,
            detour: Duration::ZERO,
        };
        let got = send(path, mbps, Duration::from_millis(tick), 10).await;
        let case = format!("{mbps} of {link} Mbit/s every {tick} ms");
        let arrived = got.arrived.len() as f64 / got.sent as f64;
        assert!(arrived >= 0.99, "{case}: only {arrived:.3} arrived");
        assert!(
            got.repairs * 2 < got.data,
            "{case}: {} bytes of repairs for {} bytes",
            got.repairs,
            got.data
        );
        // The queue of the first moments is gone.
        let limit = one_way + Duration::from_millis(100);
        let in_time = got.share_since(Duration::from_secs(3), limit, 10);
        assert!(in_time >= 0.95, "{case}: only {in_time:.3} in time");
    }
}

#[tokio::test(start_paused = true)]
async fn repairs_cover_random_loss() {
    for loss in [0.01, 0.05, 0.1] {
        let path = Path {
            mbps: 50.0,
            one_way: Duration::from_millis(50),
            loss,
            detour: Duration::ZERO,
        };
        let got = send(path, 4.0, Duration::from_millis(5), 10).await;
        // Sending again would take three times the delay.
        let in_time = got.share_since(Duration::ZERO, Duration::from_millis(75), 10);
        assert!(in_time >= 0.98, "loss {loss}: only {in_time:.4} in time");
    }
}

/// The delay looks like a queue, but fewer repairs do not help.
#[tokio::test(start_paused = true)]
async fn repairs_stay_when_they_do_not_cause_the_loss() {
    let path = Path {
        mbps: 50.0,
        one_way: Duration::from_millis(50),
        loss: 0.1,
        detour: Duration::from_millis(60),
    };
    let got = send(path, 4.0, Duration::from_millis(5), 10).await;
    let in_time = got.share_since(Duration::from_secs(5), Duration::from_millis(135), 10);
    assert!(in_time >= 0.98, "only {in_time:.4} in time");
}
