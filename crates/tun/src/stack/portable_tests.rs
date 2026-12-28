use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::{Flow, Handler, Stream};
use etherparse::{IpSlice, PacketBuilder, TcpOptionElement, TcpSlice};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    sync::{Mutex, mpsc, watch},
    time::timeout,
};

use super::{Config, Dispatcher, PacketDevice, run_with_mode, tcp::Clock};

pub(super) struct MemDevice {
    pub(super) rx: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    pub(super) tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl PacketDevice for MemDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(pkt) = self.rx.lock().await.recv().await else {
            return Ok(0);
        };
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.tx
            .send(packet.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
        Ok(packet.len())
    }
}

struct TestClock {
    micros: Arc<AtomicI64>,
    wake_tx: watch::Sender<u64>,
    seq: u64,
}

impl TestClock {
    fn new() -> (Self, Clock, watch::Receiver<u64>) {
        let micros = Arc::new(AtomicI64::new(10_000_000));
        let (wake_tx, wake_rx) = watch::channel(0u64);
        (
            Self {
                micros: micros.clone(),
                wake_tx,
                seq: 0,
            },
            Clock::Manual(micros),
            wake_rx,
        )
    }

    fn advance(&mut self, delta: Duration) {
        self.micros
            .fetch_add(delta.as_micros() as i64, Ordering::SeqCst);
        self.seq += 1;
        let _ = self.wake_tx.send(self.seq);
    }
}

struct MultiEchoHandler;

#[async_trait]
impl Handler for MultiEchoHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        let (client, mut remote) = duplex(1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok(n) = remote.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if remote.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(client))
    }
}

#[tokio::test]
async fn time_jump_10_minutes_keeps_established_tcp_and_expires_half_open_syn() {
    let (host_tx, dev_rx) = mpsc::unbounded_channel();
    let (dev_tx, mut host_rx) = mpsc::unbounded_channel();
    let device = MemDevice {
        rx: Mutex::new(dev_rx),
        tx: dev_tx,
    };
    let (mut clock_ctl, clock, wake_rx) = TestClock::new();
    let config = Config {
        max_tcp_sessions: 1,
        ..Config::default()
    };
    let dispatcher = Arc::new(Dispatcher::new(
        "vpn".into(),
        Arc::new(MultiEchoHandler),
        config.max_tcp_sessions,
    ));
    let service = run_with_mode(device, config, dispatcher, false, clock, Some(wake_rx));

    let check = async {
        let build = |port: u16, seq: u32| {
            PacketBuilder::ipv4([192, 0, 2, 10], [198, 51, 100, 20], 64).tcp(port, 443, seq, 65535)
        };

        // 1. Complete 3-way handshake on port 41000.
        let mut pkt = Vec::new();
        build(41000, 1000).syn().write(&mut pkt, &[]).unwrap();
        host_tx.send(pkt.clone()).unwrap();

        let reply = host_rx.recv().await.unwrap();
        let ip = IpSlice::from_slice(&reply).unwrap();
        let syn_ack = TcpSlice::from_slice(ip.payload().payload).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack());
        let mut srv_seq = syn_ack.sequence_number().wrapping_add(1);
        let mut cli_seq = 1001u32;

        pkt.clear();
        build(41000, cli_seq)
            .ack(srv_seq)
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();

        // Exchange payload before time jump.
        pkt.clear();
        build(41000, cli_seq)
            .ack(srv_seq)
            .psh()
            .write(&mut pkt, b"before-sleep")
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();
        cli_seq = cli_seq.wrapping_add(b"before-sleep".len() as u32);

        loop {
            let seg_pkt = host_rx.recv().await.unwrap();
            let ip = IpSlice::from_slice(&seg_pkt).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            assert!(!tcp.rst(), "unexpected RST before time jump");
            if !tcp.payload().is_empty() && tcp.sequence_number() == srv_seq {
                assert_eq!(tcp.payload(), b"before-sleep");
                srv_seq = srv_seq.wrapping_add(tcp.payload().len() as u32);
                break;
            }
        }
        pkt.clear();
        build(41000, cli_seq)
            .ack(srv_seq)
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();

        // Jump forward by 10 minutes (600s): connection must survive without abort/RST.
        clock_ctl.advance(Duration::from_secs(600));
        tokio::time::sleep(Duration::from_millis(10)).await;
        while let Ok(seg_pkt) = host_rx.try_recv() {
            let ip = IpSlice::from_slice(&seg_pkt).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            assert!(!tcp.rst(), "established connection aborted after 10m jump");
        }

        // Exchange payload after 10-minute jump.
        pkt.clear();
        build(41000, cli_seq)
            .ack(srv_seq)
            .psh()
            .write(&mut pkt, b"after-10m-jump")
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();
        cli_seq = cli_seq.wrapping_add(b"after-10m-jump".len() as u32);

        loop {
            let seg_pkt = host_rx.recv().await.unwrap();
            let ip = IpSlice::from_slice(&seg_pkt).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            assert!(!tcp.rst(), "unexpected RST after 10m jump");
            if !tcp.payload().is_empty() && tcp.sequence_number() == srv_seq {
                assert_eq!(tcp.payload(), b"after-10m-jump");
                break;
            }
        }

        // Reset first connection so the single session slot is free for the half-open SYN test.
        pkt.clear();
        build(41000, cli_seq).rst().write(&mut pkt, &[]).unwrap();
        host_tx.send(pkt.clone()).unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        while host_rx.try_recv().is_ok() {}

        // 2. Half-open SYN on port 41001 occupies max_tcp_sessions=1, then expires after 30s.
        pkt.clear();
        build(41001, 5000).syn().write(&mut pkt, &[]).unwrap();
        host_tx.send(pkt.clone()).unwrap();
        let reply = host_rx.recv().await.unwrap();
        let ip = IpSlice::from_slice(&reply).unwrap();
        let syn_ack = TcpSlice::from_slice(ip.payload().payload).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack());
        assert_eq!(syn_ack.destination_port(), 41001);

        // Advance past SYN_TIMEOUT (35s > 30s): half-open socket must abort with RST and free slot.
        clock_ctl.advance(Duration::from_secs(35));
        loop {
            let seg_pkt = host_rx.recv().await.unwrap();
            let ip = IpSlice::from_slice(&seg_pkt).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            if tcp.destination_port() == 41001 && tcp.rst() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;

        // A new SYN on port 41002 now succeeds immediately under max_tcp_sessions=1.
        pkt.clear();
        build(41002, 7000).syn().write(&mut pkt, &[]).unwrap();
        host_tx.send(pkt).unwrap();
        loop {
            let seg_pkt = host_rx.recv().await.unwrap();
            let ip = IpSlice::from_slice(&seg_pkt).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            if tcp.destination_port() == 41002 {
                assert!(tcp.syn() && tcp.ack());
                break;
            }
        }
    };

    tokio::select! {
        res = service => panic!("stack stopped unexpectedly: {res:?}"),
        res = timeout(Duration::from_secs(5), check) => res.unwrap(),
    }
}

/// Sends the whole payload on the first connection and `later` bytes of it on every other one.
struct BulkPayloadHandler {
    payload: Arc<Vec<u8>>,
    later: usize,
    served: AtomicBool,
}

#[async_trait]
impl Handler for BulkPayloadHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        let data = self.payload.clone();
        let len = match self.served.swap(true, Ordering::SeqCst) {
            true => self.later,
            false => data.len(),
        };
        let (client, mut remote) = duplex(16 * 1024);
        tokio::spawn(async move {
            let _ = remote.write_all(&data[..len]).await;
            let _ = remote.shutdown().await;
        });
        Ok(Box::new(client))
    }
}

#[tokio::test]
async fn slow_reader_completes_after_long_pause_and_abandoned_close_emits_rst() {
    const TOTAL_LEN: usize = 128 * 1024;
    let expected: Arc<Vec<u8>> =
        Arc::new((0..TOTAL_LEN).map(|i| ((i * 31 + 7) % 251) as u8).collect());

    let (host_tx, dev_rx) = mpsc::unbounded_channel();
    let (dev_tx, mut host_rx) = mpsc::unbounded_channel();
    let device = MemDevice {
        rx: Mutex::new(dev_rx),
        tx: dev_tx,
    };
    let (mut clock_ctl, clock, wake_rx) = TestClock::new();
    let config = Config {
        tcp_buffer_size: Some(16 * 1024),
        relay_buffer_size: Some(16 * 1024),
        ..Config::default()
    };
    let dispatcher = Arc::new(
        Dispatcher::new(
            "vpn".into(),
            Arc::new(BulkPayloadHandler {
                payload: expected.clone(),
                later: 16 * 1024,
                served: AtomicBool::new(false),
            }),
            config.max_tcp_sessions,
        )
        .with_relay_buffer_size(config.relay_buffer_size),
    );
    let service = run_with_mode(device, config, dispatcher, false, clock, Some(wake_rx));

    let check = async {
        let build = |port: u16, seq: u32, win: u16| {
            PacketBuilder::ipv4([192, 0, 2, 30], [198, 51, 100, 40], 64).tcp(port, 443, seq, win)
        };

        // 1. Connect on port 42000 and read first ~96 KiB so the remaining ~32 KiB (> 0) sits
        // inside smoltcp's tx_buffer after upstream closes and TcpStream enters `Closing`.
        let mut pkt = Vec::new();
        build(42000, 2000, 16384)
            .syn()
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();

        let reply = host_rx.recv().await.unwrap();
        let ip = IpSlice::from_slice(&reply).unwrap();
        let syn_ack = TcpSlice::from_slice(ip.payload().payload).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack());
        let mut expected_seq = syn_ack.sequence_number().wrapping_add(1);

        // The client half-closes at once, so the relay ends as soon as upstream does.
        pkt.clear();
        build(42000, 2001, 16384)
            .ack(expected_seq)
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();
        pkt.clear();
        build(42000, 2001, 16384)
            .ack(expected_seq)
            .fin()
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();
        let cli_seq = 2002u32;

        let mut received = Vec::with_capacity(TOTAL_LEN);
        let mut saw_fin = false;

        let absorb = |seg_pkt: &[u8],
                      port: u16,
                      received: &mut Vec<u8>,
                      expected_seq: &mut u32,
                      saw_fin: &mut bool|
         -> Option<bool> {
            let ip = IpSlice::from_slice(seg_pkt).ok()?;
            let tcp = TcpSlice::from_slice(ip.payload().payload).ok()?;
            if tcp.destination_port() != port {
                return None;
            }
            if tcp.rst() {
                return Some(true);
            }
            let payload = tcp.payload();
            let offset = expected_seq.wrapping_sub(tcp.sequence_number()) as i32;
            if offset >= 0 && (offset as usize) <= payload.len() {
                let new_bytes = &payload[offset as usize..];
                received.extend_from_slice(new_bytes);
                *expected_seq = expected_seq.wrapping_add(new_bytes.len() as u32);
                if tcp.fin() && !*saw_fin {
                    *saw_fin = true;
                    *expected_seq = expected_seq.wrapping_add(1);
                }
            }
            Some(false)
        };

        while received.len() < 96 * 1024 {
            let seg_pkt = host_rx.recv().await.unwrap();
            assert_eq!(
                absorb(
                    &seg_pkt,
                    42000,
                    &mut received,
                    &mut expected_seq,
                    &mut saw_fin
                ),
                Some(false)
            );
            while let Ok(more) = host_rx.try_recv() {
                assert_eq!(
                    absorb(&more, 42000, &mut received, &mut expected_seq, &mut saw_fin),
                    Some(false)
                );
            }
            let adv_win = if received.len() >= 96 * 1024 {
                0
            } else {
                16384
            };
            pkt.clear();
            build(42000, cli_seq, adv_win)
                .ack(expected_seq)
                .write(&mut pkt, &[])
                .unwrap();
            host_tx.send(pkt.clone()).unwrap();
        }

        // Let upstream finish writing the tail into smoltcp tx_buffer and enter `Closing`.
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!saw_fin && received.len() < TOTAL_LEN);

        // Pause reading for 25s (> original 10s LINGER) in silence, then 3 x 50s while answering
        // zero-window probes (total 175s paused without reading a single byte).
        clock_ctl.advance(Duration::from_secs(25));
        tokio::time::sleep(Duration::from_millis(10)).await;
        for _ in 0..3 {
            clock_ctl.advance(Duration::from_secs(50));
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut got_probe = false;
            while let Ok(probe) = host_rx.try_recv() {
                let ip = IpSlice::from_slice(&probe).unwrap();
                let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
                if tcp.destination_port() == 42000 {
                    assert!(!tcp.rst(), "paused reader received premature RST");
                    got_probe = true;
                }
            }
            if got_probe {
                pkt.clear();
                build(42000, cli_seq, 0)
                    .ack(expected_seq)
                    .write(&mut pkt, &[])
                    .unwrap();
                host_tx.send(pkt.clone()).unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        // Re-open window and drain the rest of the 128 KiB payload to FIN.
        pkt.clear();
        build(42000, cli_seq, 32768)
            .ack(expected_seq)
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();

        // In LAST-ACK smoltcp learns about the window only from the answer to its next probe.
        tokio::time::sleep(Duration::from_millis(5)).await;
        clock_ctl.advance(Duration::from_secs(60));

        while !saw_fin {
            let seg_pkt = host_rx.recv().await.unwrap();
            assert_eq!(
                absorb(
                    &seg_pkt,
                    42000,
                    &mut received,
                    &mut expected_seq,
                    &mut saw_fin
                ),
                Some(false)
            );
            while let Ok(more) = host_rx.try_recv() {
                assert_eq!(
                    absorb(&more, 42000, &mut received, &mut expected_seq, &mut saw_fin),
                    Some(false)
                );
            }
            pkt.clear();
            build(42000, cli_seq, 32768)
                .ack(expected_seq)
                .write(&mut pkt, &[])
                .unwrap();
            host_tx.send(pkt.clone()).unwrap();
        }
        assert_eq!(received.len(), TOTAL_LEN);
        assert_eq!(&received, expected.as_slice());

        // 2. Abandoned closing connection with unread data must send RST when giving up.
        pkt.clear();
        build(42001, 9000, 16384)
            .syn()
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();
        let mut expected_seq2 = loop {
            let seg_pkt = host_rx.recv().await.unwrap();
            let ip = IpSlice::from_slice(&seg_pkt).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            if tcp.destination_port() == 42001 && tcp.syn() && tcp.ack() {
                break tcp.sequence_number().wrapping_add(1);
            }
        };
        let mut rx2 = Vec::new();
        let mut fin2 = false;
        pkt.clear();
        build(42001, 9001, 0)
            .ack(expected_seq2)
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();
        pkt.clear();
        build(42001, 9001, 0)
            .ack(expected_seq2)
            .fin()
            .write(&mut pkt, &[])
            .unwrap();
        host_tx.send(pkt.clone()).unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        while let Ok(more) = host_rx.try_recv() {
            let _ = absorb(&more, 42001, &mut rx2, &mut expected_seq2, &mut fin2);
        }

        // Peer disappears completely (no ACKs, no ZWP replies) past CLOSING_DATA_STALL (120s).
        clock_ctl.advance(Duration::from_secs(130));
        loop {
            let seg_pkt = host_rx.recv().await.unwrap();
            let ip = IpSlice::from_slice(&seg_pkt).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            if tcp.destination_port() == 42001 && tcp.rst() {
                break;
            }
        }
    };

    tokio::select! {
        res = service => panic!("stack stopped unexpectedly: {res:?}"),
        res = timeout(Duration::from_secs(5), check) => res.unwrap(),
    }
}

/// Writes everything before it reads anything.
struct WriteFirstHandler(usize);

#[async_trait]
impl Handler for WriteFirstHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        let len = self.0;
        let (client, mut remote) = duplex(1024);
        tokio::spawn(async move {
            let _ = remote.write_all(&vec![7; len]).await;
            let _ = tokio::io::copy(&mut remote, &mut tokio::io::sink()).await;
        });
        Ok(Box::new(client))
    }
}

#[tokio::test]
async fn a_client_that_filled_a_larger_window_can_still_confirm_data() {
    const TOTAL: usize = 700 * 1024;
    let (host_tx, dev_rx) = mpsc::unbounded_channel();
    let (dev_tx, mut host_rx) = mpsc::unbounded_channel();
    let device = MemDevice {
        rx: Mutex::new(dev_rx),
        tx: dev_tx,
    };
    let (_clock_ctl, clock, wake_rx) = TestClock::new();
    let config = Config {
        tcp_buffer_size: Some(128 * 1024),
        ..Config::default()
    };
    let dispatcher = Arc::new(Dispatcher::new(
        "vpn".into(),
        Arc::new(WriteFirstHandler(TOTAL)),
        config.max_tcp_sessions,
    ));
    let service = run_with_mode(device, config, dispatcher, false, clock, Some(wake_rx));

    let check = async {
        let send = |seq: u32, ack: u32, payload: &[u8]| {
            let mut packet = Vec::new();
            PacketBuilder::ipv4([192, 0, 2, 50], [198, 51, 100, 60], 64)
                .tcp(43000, 443, seq, 65535)
                .ack(ack)
                .write(&mut packet, payload)
                .unwrap();
            host_tx.send(packet).unwrap();
        };
        let mut syn = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 50], [198, 51, 100, 60], 64)
            .tcp(43000, 443, 999, 65535)
            .syn()
            .options(&[
                TcpOptionElement::MaximumSegmentSize(1460),
                TcpOptionElement::WindowScale(0),
            ])
            .unwrap()
            .write(&mut syn, &[])
            .unwrap();
        host_tx.send(syn).unwrap();
        let reply = host_rx.recv().await.unwrap();
        let ip = IpSlice::from_slice(&reply).unwrap();
        let syn_ack = TcpSlice::from_slice(ip.payload().payload).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack());
        let mut next = syn_ack.sequence_number().wrapping_add(1);
        send(1000, next, &[]);

        let (mut acked, mut window_end, mut furthest) = (1000u32, 0u32, 0u32);
        let mut received = 0;
        let mut single_bytes = 0;
        loop {
            while let Ok(Some(packet)) = timeout(Duration::from_millis(50), host_rx.recv()).await {
                let ip = IpSlice::from_slice(&packet).unwrap();
                let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
                acked = tcp.acknowledgment_number();
                window_end = acked + (u32::from(tcp.window_size()) << 3);
                furthest = furthest.max(window_end);
                if tcp.sequence_number() == next {
                    next = next.wrapping_add(tcp.payload().len() as u32);
                    received += tcp.payload().len();
                }
            }
            let left = furthest - acked;
            if left > 1380 {
                let mut seq = acked;
                while furthest - seq > 1380 {
                    send(seq, next - received as u32, &[1; 1380]);
                    seq += 1380;
                }
            } else if single_bytes < 8 || left.is_multiple_of(8) {
                single_bytes += 1;
                send(acked, next - received as u32, &[1]);
            } else {
                break;
            }
        }
        assert!(window_end < furthest);
        send(
            acked,
            next - received as u32,
            &vec![1; (furthest - acked) as usize],
        );

        while received < TOTAL {
            send(furthest, next, &[]);
            let packet = host_rx.recv().await.unwrap();
            let ip = IpSlice::from_slice(&packet).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            assert!(!tcp.rst());
            if tcp.sequence_number() == next {
                next = next.wrapping_add(tcp.payload().len() as u32);
                received += tcp.payload().len();
            }
        }
    };

    tokio::select! {
        res = service => panic!("stack stopped unexpectedly: {res:?}"),
        res = timeout(Duration::from_secs(20), check) => res.unwrap(),
    }
}
