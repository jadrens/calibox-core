use crate::{shaper::Gate, *};
use anyhow::Result;
use calibox_transport::udp::Datagram;
use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::{Instant, sleep, timeout},
};

const MB: f64 = 1e6;

fn qos(yaml: serde_json::Value, sharing: bool) -> Qos {
    let qos = Qos::new(serde_json::from_value(yaml).unwrap());
    qos.set_sharing(sharing);
    qos
}

fn fixed(rate: &str) -> Qos {
    qos(
        serde_json::json!({"enable": true, "up": rate, "down": rate}),
        true,
    )
}

fn tag(name: &str, spec: &str) -> RuleTag {
    RuleTag::new(RuleQos::parse(spec).unwrap(), "DOMAIN", name, "DIRECT")
}

/// A network bottleneck the shaper knows nothing about.
struct Link {
    rate: AtomicU64,
    free_at: Mutex<Instant>,
}

impl Link {
    fn new(rate: f64) -> Arc<Self> {
        Arc::new(Self {
            rate: AtomicU64::new(rate as u64),
            free_at: Mutex::new(Instant::now()),
        })
    }

    async fn carry(&self, bytes: usize) {
        let until = {
            let mut free_at = self.free_at.lock();
            let spent = Duration::from_secs_f64(bytes as f64 / self.rate.load(Relaxed) as f64);
            *free_at = (*free_at).max(Instant::now()) + spent;
            *free_at
        };
        tokio::time::sleep_until(until).await;
    }
}

struct Load {
    bytes: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Load {
    /// Move data as fast as the shaper and the link let it, `pause` apart.
    fn start(qos: &Qos, tag: Option<&RuleTag>, link: Option<Arc<Link>>, pause: Duration) -> Self {
        let flow = qos.attach(tag).expect("flow is shaped");
        let bytes = Arc::new(AtomicU64::new(0));
        let sent = bytes.clone();
        let task = tokio::spawn(async move {
            let mut gate = Gate::new(flow.down.clone(), flow.class);
            loop {
                gate.open().await;
                let op = gate.op();
                match &link {
                    Some(link) => link.carry(op).await,
                    None => tokio::task::yield_now().await,
                }
                gate.charge(op);
                sent.fetch_add(op as u64, Relaxed);
                if !pause.is_zero() {
                    sleep(pause).await;
                }
            }
        });
        Self { bytes, task }
    }

    fn take(&self) -> f64 {
        self.bytes.swap(0, Relaxed) as f64
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn near(value: f64, expected: f64, tolerance: f64) {
    assert!(
        (value / expected - 1.0).abs() <= tolerance,
        "{value} is not within {tolerance} of {expected}"
    );
}

#[tokio::test(start_paused = true)]
async fn weights_split_a_full_link_and_unused_share_spills_over() {
    let qos = fixed("10MB");
    let heavy = Load::start(&qos, Some(&tag("a", "p300")), None, Duration::ZERO);
    // Several flows of one rule share its weight.
    let light: Vec<_> = (0..4)
        .map(|_| Load::start(&qos, Some(&tag("b", "p100")), None, Duration::ZERO))
        .collect();
    sleep(Duration::from_secs(1)).await;
    heavy.take();
    light.iter().for_each(|load| _ = load.take());
    sleep(Duration::from_secs(5)).await;
    near(heavy.take(), 37.5 * MB, 0.03);
    let each: Vec<_> = light.iter().map(Load::take).collect();
    near(each.iter().sum(), 12.5 * MB, 0.03);
    each.iter()
        .for_each(|bytes| near(*bytes, 12.5 / 4.0 * MB, 0.1));

    drop(light);
    sleep(Duration::from_secs(1)).await;
    heavy.take();
    sleep(Duration::from_secs(5)).await;
    near(heavy.take(), 50.0 * MB, 0.03);
}

#[tokio::test(start_paused = true)]
async fn light_traffic_is_not_delayed_by_a_saturating_class() {
    let qos = fixed("10MB");
    let _bulk = Load::start(&qos, None, None, Duration::ZERO);
    let flow = qos.attach(Some(&tag("ssh", "p500"))).unwrap();
    let mut gate = Gate::new(flow.up.clone(), flow.class);
    for _ in 0..200 {
        let start = Instant::now();
        gate.open().await;
        assert!(start.elapsed().is_zero());
        gate.charge(1000);
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn pauses_do_not_earn_extra_bandwidth() {
    // Bursts just far enough apart for the classes to go idle in between.
    let qos = fixed("100KB");
    let flows = ["a", "b"].map(|name| qos.attach(Some(&tag(name, "p100"))).unwrap());
    let sent = Arc::new(AtomicU64::new(0));
    for flow in flows {
        let sent = sent.clone();
        tokio::spawn(async move {
            let mut gate = Gate::new(flow.up.clone(), flow.class);
            loop {
                for _ in 0..30 {
                    gate.open().await;
                    gate.charge(1000);
                    sent.fetch_add(1000, Relaxed);
                }
                sleep(Duration::from_millis(110)).await;
            }
        });
    }
    sleep(Duration::from_secs(20)).await;
    let rate = sent.load(Relaxed) as f64 / 20.0;
    assert!(rate < 110_000.0, "{rate} B/s through a 100 KB/s link");
}

#[tokio::test(start_paused = true)]
async fn limit_allows_its_bucket_then_holds_the_rate() {
    // Only a limit: the link is not shared and other flows stay untouched.
    let qos = qos(serde_json::json!({"enable": true}), false);
    assert!(qos.attach(None).is_none());
    let rule = tag("a", "u5MB:d1MB2");
    let loads: Vec<_> = (0..3)
        .map(|_| Load::start(&qos, Some(&rule), None, Duration::ZERO))
        .collect();
    let total = || loads.iter().map(Load::take).sum::<f64>();
    sleep(Duration::from_millis(100)).await;
    near(total(), 2.1 * MB, 0.05);
    sleep(Duration::from_secs(10)).await;
    near(total(), 10.0 * MB, 0.02);
    // Reconnecting does not hand out a fresh bucket.
    drop(loads);
    let again = Load::start(&qos, Some(&rule), None, Duration::ZERO);
    sleep(Duration::from_secs(1)).await;
    near(again.take(), MB, 0.1);
}

#[tokio::test(start_paused = true)]
async fn limit_and_weight_combine() {
    let qos = fixed("10MB");
    let capped = Load::start(&qos, Some(&tag("a", "p900:d2MB0.5")), None, Duration::ZERO);
    let rest = Load::start(&qos, None, None, Duration::ZERO);
    sleep(Duration::from_secs(2)).await;
    (capped.take(), rest.take());
    sleep(Duration::from_secs(5)).await;
    near(capped.take(), 10.0 * MB, 0.03);
    near(rest.take(), 40.0 * MB, 0.03);
}

#[tokio::test(start_paused = true)]
async fn auto_finds_the_link_rate_and_follows_it() {
    let qos = qos(serde_json::json!({"enable": true}), true);
    let link = Link::new(10.0 * MB);
    let rules = [tag("a", "p300"), tag("b", "p100")];
    let heavy: Vec<_> = (0..4)
        .map(|_| Load::start(&qos, Some(&rules[0]), Some(link.clone()), Duration::ZERO))
        .collect();
    let sum = |loads: &[Load]| loads.iter().map(Load::take).sum::<f64>();

    // Alone, a class gets the whole link.
    sleep(Duration::from_secs(10)).await;
    near(sum(&heavy), 100.0 * MB, 0.02);

    // As many flows each: without shaping this would be an even split.
    let light: Vec<_> = (0..4)
        .map(|_| Load::start(&qos, Some(&rules[1]), Some(link.clone()), Duration::ZERO))
        .collect();
    for rate in [10.0, 40.0, 5.0] {
        link.rate.store((rate * MB) as u64, Relaxed);
        sleep(Duration::from_secs(60)).await;
        (sum(&heavy), sum(&light));
        sleep(Duration::from_secs(60)).await;
        let (a, b) = (sum(&heavy), sum(&light));
        println!(
            "link {rate} MB/s: {:.2} + {:.2} MB/s",
            a / 60.0 / MB,
            b / 60.0 / MB
        );
        near(a + b, rate * 60.0 * MB, 0.1);
        assert!(a / b > 2.3, "weights must hold: {a} / {b}");
    }
}

#[tokio::test]
async fn shaped_stream_keeps_data_intact() -> Result<()> {
    let qos = fixed("20MB");
    let (near_end, mut far) = tokio::io::duplex(256 * 1024);
    let stream = qos.attach(None).unwrap().stream(Box::new(near_end));
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let (mut read, mut write) = tokio::io::split(stream);
    let echo = tokio::spawn(async move {
        let mut all = Vec::new();
        far.read_to_end(&mut all).await?;
        far.write_all(&all).await?;
        far.shutdown().await
    });
    let sent = data.clone();
    tokio::spawn(async move {
        write.write_all(&sent).await?;
        write.shutdown().await
    });
    let mut back = Vec::new();
    read.read_to_end(&mut back).await?;
    echo.await??;
    assert!(back == data);
    Ok(())
}

struct Pipe(
    mpsc::UnboundedSender<Vec<u8>>,
    mpsc::UnboundedReceiver<Vec<u8>>,
);

#[async_trait::async_trait]
impl Datagram for Pipe {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        Ok(self.0.send(packet)?)
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.1.recv().await.ok_or_else(|| anyhow::anyhow!("closed"))
    }
}

#[tokio::test(start_paused = true)]
async fn throttled_udp_upload_does_not_block_downloads() -> Result<()> {
    let config = serde_json::json!({"enable": true, "up": "10KB", "down": "10MB"});
    let qos = qos(config, true);
    let (out_tx, mut out) = mpsc::unbounded_channel();
    let (reply, replies) = mpsc::unbounded_channel();
    let mut session = qos
        .attach(None)
        .unwrap()
        .datagram(Box::new(Pipe(out_tx, replies)));
    // The first 32 KiB pass at once, the rest is paced at 10 KB/s.
    for i in 0..60u8 {
        session.send(vec![i; 1000]).await?;
    }
    let burst = out.len();
    assert!((30..40).contains(&burst), "{burst}");
    let start = Instant::now();
    reply.send(vec![1])?;
    assert_eq!(session.recv().await?, [1]);
    assert!(start.elapsed().is_zero());

    // Queued uploads keep flowing while the caller only receives, across cancelled receives.
    while out.len() < 60 {
        assert!(start.elapsed() < Duration::from_secs(5));
        let _ = timeout(Duration::from_millis(7), session.recv()).await;
    }
    near(start.elapsed().as_secs_f64(), 2.8, 0.2);
    for i in 0..60u8 {
        assert_eq!(out.recv().await.unwrap()[0], i);
    }
    Ok(())
}

#[test]
fn config_block() {
    let config: QosConfig =
        serde_json::from_str(r#"{"enable":true,"up":"50Mbps","default-weight":50}"#).unwrap();
    assert_eq!(config.up, Bandwidth::Fixed(Rate::parse("50Mbps").unwrap()));
    assert_eq!((config.down, config.default_weight), (Bandwidth::Auto, 50));
    assert!(!QosConfig::default().enable);
    for bad in [
        r#"{"up":"fast"}"#,
        r#"{"default-weight":0}"#,
        r#"{"bandwidth":"1MB"}"#,
    ] {
        assert!(serde_json::from_str::<QosConfig>(bad).is_err(), "{bad}");
    }
}

fn limit(tx: Option<&str>, rx: Option<&str>) -> Arc<OutboundLimit> {
    let rate = |raw: Option<&str>| raw.map(|raw| Rate::parse(raw).unwrap());
    let config = RateLimit {
        enable: true,
        tx: rate(tx),
        rx: rate(rx),
    };
    Arc::new(OutboundLimit::new(config).unwrap())
}

/// The sender only slows down if the excess is lost soon, not delayed.
#[tokio::test(start_paused = true)]
async fn udp_downloads_over_the_limit_are_dropped_and_not_delayed() -> Result<()> {
    let limit = limit(None, Some("1MB"));
    let (out, _uploads) = mpsc::unbounded_channel();
    let (reply, replies) = mpsc::unbounded_channel();
    let mut session = limit.datagram(Box::new(Pipe(out, replies)));
    let start = Instant::now();
    let now = move || start.elapsed().as_micros() as u64;
    // Four times the limit.
    tokio::spawn(async move {
        loop {
            for _ in 0..4 {
                let mut packet = now().to_be_bytes().to_vec();
                packet.resize(1000, 0);
                if reply.send(packet).is_err() {
                    return;
                }
            }
            sleep(Duration::from_millis(1)).await;
        }
    });
    let (mut bytes, mut oldest) = (0, 0);
    while start.elapsed() < Duration::from_secs(5) {
        let packet = session.recv().await?;
        bytes += packet.len();
        oldest = oldest.max(now() - u64::from_be_bytes(packet[..8].try_into()?));
    }
    near(bytes as f64, 5.1 * MB, 0.03);
    assert!(oldest < 50_000, "{oldest} us");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn udp_gets_its_part_beside_a_stream() -> Result<()> {
    let limit = limit(None, Some("1MB"));
    let (client, mut server) = tokio::io::duplex(65536);
    let mut stream = limit.flow.stream(Box::new(client));
    tokio::spawn(async move { while server.write_all(&[0; 65536]).await.is_ok() {} });
    tokio::spawn(async move {
        let mut buf = vec![0; 65536];
        while stream.read(&mut buf).await.is_ok() {}
    });
    let (out, _uploads) = mpsc::unbounded_channel();
    let (reply, replies) = mpsc::unbounded_channel();
    let mut session = limit.datagram(Box::new(Pipe(out, replies)));
    tokio::spawn(async move {
        // Twice the limit.
        while (0..10).all(|_| reply.send(vec![0; 200]).is_ok()) {
            sleep(Duration::from_millis(1)).await;
        }
    });
    let start = Instant::now();
    let mut bytes = 0;
    while start.elapsed() < Duration::from_secs(5) {
        bytes += session.recv().await?.len();
    }
    // Half of it.
    near(bytes as f64, 2.5 * MB, 0.2);
    Ok(())
}

#[test]
fn rate_limit_block() {
    let parse = |json: &str| serde_json::from_str::<RateLimit>(json);
    let both = parse(r#"{"tx":"20Mbps","rx":"100MiB"}"#).unwrap();
    assert!(both.enable && OutboundLimit::new(both).is_some());
    let off = parse(r#"{"enable":false,"rx":"1MB"}"#).unwrap();
    off.validate().unwrap();
    assert!(OutboundLimit::new(off).is_none());
    assert!(parse("{}").unwrap().validate().is_err());
    for bad in [r#"{"rx":"fast"}"#, r#"{"rx":null}"#, r#"{"down":"1MB"}"#] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}
