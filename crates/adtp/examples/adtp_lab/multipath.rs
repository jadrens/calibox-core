//! Routes per 5-tuple: every client socket gets a route of its own, as ECMP routers hand them out
//! by the hash of the addresses and ports.
//!
//! Usage: `adtp_lab --multipath [--sockets 1:0,1:1,2,4] [--scenario <substring>] [--seeds 20 | --seed 7]
//! [--variant default] [--down] [--json out.json]`. `1:<k>` is a single socket whose hash picked
//! route `k`. Rates and delays of every route differ by up to 10% between seeds.

use std::collections::HashMap;

use super::*;

struct Route {
    link: Link,
    /// Takes the place of `link` from this time (s) on.
    later: Option<(f64, Link)>,
    /// Routes with the same number share one bottleneck queue in each direction.
    queue: usize,
}

struct MpScenario {
    name: &'static str,
    routes: Vec<Route>,
    workloads: Vec<Workload>,
    /// A second connection with one socket sends the same bulk data over route 0.
    rival: bool,
    limit_s: f64,
}

fn own(queue: usize, link: Link) -> Route {
    Route {
        link,
        later: None,
        queue,
    }
}

fn mp_scenarios() -> Vec<MpScenario> {
    let l50 = Link::new(50.0, 30.0);
    let sc = |name, routes, workloads| MpScenario {
        name,
        routes,
        workloads,
        rival: false,
        limit_s: 60.0,
    };
    let four = |link: Link, shared: bool| -> Vec<Route> {
        (0..4)
            .map(|i| own(if shared { 0 } else { i }, link))
            .collect()
    };
    let big = || vec![bulk(40 * MB)];
    vec![
        sc("a-equal", vec![own(0, l50), own(1, l50)], big()),
        sc("a4-equal", four(l50, false), vec![bulk(80 * MB)]),
        sc("a-short", vec![own(0, l50), own(1, l50)], vec![bulk(MB)]),
        sc(
            "b-rates",
            vec![own(0, Link::new(80.0, 30.0)), own(1, Link::new(20.0, 30.0))],
            big(),
        ),
        sc("c-lossy2", vec![own(0, l50), own(1, l50.loss(0.02))], big()),
        sc(
            "c-lossy10",
            vec![own(0, l50), own(1, l50.loss(0.10))],
            big(),
        ),
        sc(
            "c-burst",
            vec![own(0, l50), own(1, l50.ge(0.01, 0.25))],
            big(),
        ),
        sc(
            "d-rtts",
            vec![own(0, l50), own(1, Link::new(50.0, 60.0))],
            big(),
        ),
        sc(
            "d-rtts-short",
            vec![own(0, l50), own(1, Link::new(50.0, 60.0))],
            vec![bulk(MB)],
        ),
        sc(
            "d-interactive",
            vec![own(0, l50), own(1, Link::new(50.0, 60.0).loss(0.02))],
            vec![interactive(10.0)],
        ),
        sc(
            "d-mixed",
            vec![own(0, l50), own(1, Link::new(50.0, 60.0))],
            vec![interactive(5.0), bulk(40 * MB)],
        ),
        sc("e-shared", four(l50, true), big()),
        sc("e-shared-shallow", four(l50.queue(15.0), true), big()),
        MpScenario {
            rival: true,
            ..sc("e-shared-rival", four(l50, true), vec![bulk(30 * MB)])
        },
        MpScenario {
            rival: true,
            ..sc(
                "e-shallow-rival",
                four(l50.queue(15.0), true),
                vec![bulk(30 * MB)],
            )
        },
        sc(
            "f-policer",
            four(Link::new(20.0, 30.0).policer(64_000.0), false),
            big(),
        ),
        sc(
            "f-policer-shared",
            four(Link::new(20.0, 30.0).policer(64_000.0), true),
            vec![bulk(20 * MB)],
        ),
        // Long enough to see what the paths settle at.
        sc("long-a4", four(l50, false), vec![bulk(400 * MB)]),
        sc("long-shared", four(l50, true), vec![bulk(120 * MB)]),
        sc(
            "long-shallow",
            four(l50.queue(15.0), true),
            vec![bulk(120 * MB)],
        ),
        MpScenario {
            rival: true,
            ..sc("long-rival", four(l50, true), vec![bulk(80 * MB)])
        },
        MpScenario {
            rival: true,
            ..sc(
                "long-shallow-rival",
                four(l50.queue(15.0), true),
                vec![bulk(80 * MB)],
            )
        },
        sc(
            "long-policer",
            four(Link::new(20.0, 30.0).policer(64_000.0), false),
            vec![bulk(160 * MB)],
        ),
        sc(
            "g-dies",
            vec![
                own(0, l50),
                Route {
                    later: Some((3.0, l50.down())),
                    ..own(1, l50)
                },
            ],
            big(),
        ),
        sc(
            "g-first-dies",
            vec![
                Route {
                    later: Some((3.0, l50.down())),
                    ..own(0, l50)
                },
                own(1, l50),
            ],
            big(),
        ),
    ]
}

/// The routes as one seed sees them.
#[derive(Clone)]
struct World {
    epoch: Instant,
    seed: u64,
    schedules: Vec<Schedule>,
    queues: Vec<(SharedQ, SharedQ)>,
}

impl World {
    fn new(sc: &MpScenario, seed: u64) -> Self {
        let epoch = Instant::now();
        let mut rng = Rng::new(seed.wrapping_mul(0x51_7C_C1));
        let mut queues: Vec<(SharedQ, SharedQ, f64, f64)> = Vec::new();
        for _ in 0..=sc.routes.iter().map(|r| r.queue).max().unwrap_or(0) {
            queues.push((
                SharedQueue::new(epoch),
                SharedQueue::new(epoch),
                0.9 + 0.2 * rng.next_f64(),
                0.9 + 0.2 * rng.next_f64(),
            ));
        }
        let vary = |mut l: Link, q: usize| {
            l.rate_bps *= queues[q].2;
            l.delay_ms *= queues[q].3;
            l
        };
        Self {
            epoch,
            seed,
            schedules: sc
                .routes
                .iter()
                .map(|r| {
                    let mut s = vec![(0.0, vary(r.link, r.queue))];
                    s.extend(r.later.map(|(t, l)| (t, vary(l, r.queue))));
                    s
                })
                .collect(),
            queues: sc
                .routes
                .iter()
                .map(|r| (queues[r.queue].0.clone(), queues[r.queue].1.clone()))
                .collect(),
        }
    }

    /// What all routes can carry together, in Mbit/s, before anything dies.
    fn capacity(&self, sc: &MpScenario) -> f64 {
        let mut seen = Vec::new();
        let mut sum = 0.0;
        for (r, s) in sc.routes.iter().zip(&self.schedules) {
            if !seen.contains(&r.queue) {
                seen.push(r.queue);
                sum += s[0].1.rate_bps * (1.0 - s[0].1.loss_stationary()) / 1e6;
            }
        }
        sum
    }
}

type Inbox = mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>;

/// The far end of all routes: one address that answers every client over the route it came from.
struct ServerSide {
    local: SocketAddr,
    legs: Mutex<HashMap<SocketAddr, Arc<LabCarrier>>>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
}

impl PacketCarrier for ServerSide {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        link_mtu
            .saturating_sub(if is_ipv6 { 48 } else { 28 })
            .max(128)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let leg = self.legs.lock().unwrap().get(&dst).cloned();
            match leg {
                Some(leg) => leg.send_inner(dst, packet).await,
                None => Ok(()),
            }
        })
    }
    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let (pkt, src) = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        })
    }
}

/// Opens client sockets, each on the next route.
struct Dialer {
    world: World,
    server: Arc<ServerSide>,
    inbox: Inbox,
    first_route: usize,
    base_port: u16,
    opened: AtomicU64,
    /// Uplink and downlink bytes per route.
    counters: Mutex<Vec<(usize, Arc<Counters>, Arc<Counters>)>>,
}

impl Dialer {
    fn dial(&self) -> Arc<dyn PacketCarrier> {
        let n = self.opened.fetch_add(1, Ordering::Relaxed);
        let route = (self.first_route + n as usize) % self.world.schedules.len();
        let local: SocketAddr = ([127, 0, 0, 1], self.base_port + n as u16).into();
        let (to_client, from_server) = mpsc::unbounded_channel();
        let leg = |local, tx: Inbox, rx, q: &SharedQ, dir: u64| {
            let cnt = Arc::new(Counters::default());
            Arc::new(LabCarrier {
                local,
                epoch: self.world.epoch,
                sched: self.world.schedules[route].clone(),
                pipe: Pipe::spawn(tx),
                rx: tokio::sync::Mutex::new(rx),
                st: Mutex::new(DirState {
                    rng: Rng::new(
                        self.world
                            .seed
                            .wrapping_mul(0x1000_0001)
                            .wrapping_add(u64::from(self.base_port) << 20)
                            .wrapping_add(2 * n + dir),
                    ),
                    bad: false,
                    last_deliver: self.world.epoch,
                    seq: 0,
                }),
                q: q.clone(),
                cnt,
            })
        };
        let (up_q, down_q) = &self.world.queues[route];
        let up = leg(local, self.inbox.clone(), from_server, up_q, 0);
        let unused = mpsc::unbounded_channel().1;
        let down = leg(self.server.local, to_client, unused, down_q, 1);
        self.counters
            .lock()
            .unwrap()
            .push((route, up.cnt.clone(), down.cnt.clone()));
        self.server.legs.lock().unwrap().insert(local, down);
        up
    }

    fn route_bytes(&self, down: bool) -> Vec<u64> {
        let mut out = vec![0; self.world.schedules.len()];
        for (route, up, dn) in self.counters.lock().unwrap().iter() {
            let c = if down { dn } else { up };
            out[*route] += c.wire_bytes.load(Ordering::Relaxed);
        }
        out
    }
}

#[derive(Clone, Default)]
struct MpResult {
    complete: bool,
    capacity: f64,
    goodput: f64,
    rival_goodput: f64,
    stall_ms: f64,
    p50_ms: f64,
    p99_ms: f64,
    overhead: f64,
    q_mean_ms: f64,
    q_p95_ms: f64,
    route_bytes: Vec<u64>,
}

struct HostResult {
    samples: Vec<Vec<(f64, f64, usize)>>,
    complete: bool,
    route_bytes: Vec<u64>,
}

async fn run_host(
    world: World,
    workloads: Vec<Workload>,
    variant: &str,
    (sockets, first_route): (u8, usize),
    base_port: u16,
    limit_s: f64,
) -> Result<HostResult> {
    let epoch = world.epoch;
    let sa: SocketAddr = ([127, 0, 0, 1], base_port).into();
    let (inbox, rx) = mpsc::unbounded_channel();
    let server = Arc::new(ServerSide {
        local: sa,
        legs: Mutex::default(),
        rx: tokio::sync::Mutex::new(rx),
    });
    let seed = world.seed;
    let dialer = Arc::new(Dialer {
        world,
        server: server.clone(),
        inbox,
        first_route,
        base_port: base_port + 1,
        opened: AtomicU64::new(0),
        counters: Mutex::default(),
    });
    let mut srv_cfg = ServerConfig {
        listen_addr: sa,
        psks: vec![PSK],
        cipher: CipherSuite::None,
        ..Default::default()
    };
    let mut cli_cfg = ClientConfig {
        server_addr: sa,
        psk: Some(PSK),
        cipher: CipherSuite::None,
        handshake_timeout_ms: 10_000,
        sockets,
        ..Default::default()
    };
    apply_variant(variant, &mut cli_cfg, &mut srv_cfg)?;
    let listener = AdtpListener::with_carrier(srv_cfg, server)?;
    let d = dialer.clone();
    let pool = AdtpClientPool::with_carrier_factory(
        cli_cfg,
        Arc::new(move |_| {
            let c = d.dial();
            Box::pin(async move { Ok(c) })
        }),
    )?;

    let samples: Vec<Samples> = workloads.iter().map(|_| Samples::default()).collect();
    let (wls, out) = (workloads.clone(), samples.clone());
    let srv = tokio::spawn(async move {
        while let Ok(conn) = listener.accept().await {
            let (wls, out) = (wls.clone(), out.clone());
            tokio::spawn(async move {
                while let Ok(mut s) = conn.accept_stream().await {
                    let (wls, out) = (wls.clone(), out.clone());
                    tokio::spawn(async move {
                        let mut idx = [0u8; 1];
                        if s.read_exact(&mut idx).await.is_err() {
                            return;
                        }
                        let i = idx[0] as usize;
                        if wls[i].down {
                            send_stream(s, epoch, wls[i].kind).await;
                        } else {
                            recv_all(s, epoch, out[i].clone()).await;
                        }
                    });
                }
            });
        }
    });

    let conn = pool.connect().await?;
    let mut tasks = Vec::new();
    for (i, w) in workloads.iter().enumerate() {
        for at in arrivals(w, i, seed) {
            let (conn, w, out) = (conn.clone(), *w, samples[i].clone());
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs_f64(at)).await;
                let Ok(mut s) = conn.open_stream().await else {
                    return;
                };
                if s.write_all(&[i as u8]).await.is_err() {
                    return;
                }
                if w.down {
                    recv_all(s, epoch, out).await;
                } else {
                    send_stream(s, epoch, w.kind).await;
                }
            }));
        }
    }
    let offered: Vec<usize> = workloads.iter().map(Workload::total_bytes).collect();
    let deadline = epoch + Duration::from_secs_f64(limit_s);
    let trace = std::env::var_os("ADTP_LAB_TRACE").is_some();
    let mut ticks = 0u64;
    let complete = loop {
        let got: Vec<usize> = samples
            .iter()
            .map(|s| s.lock().unwrap().iter().map(|x| x.2).sum())
            .collect();
        if got.iter().zip(&offered).all(|(g, o)| g >= o) {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        ticks += 1;
        if trace && ticks.is_multiple_of(25) {
            let st = conn.stats();
            eprintln!(
                "{base_port} t={:5.2} got={:6.2}MB pace={:6.1}Mbps cwnd={:7} srtt={:5.1} active={} retx={} routes={:?}",
                Instant::now().duration_since(epoch).as_secs_f64(),
                got.iter().sum::<usize>() as f64 / 1e6,
                st.pacing_rate_bps as f64 * 8.0 / 1e6,
                st.cwnd_bytes,
                st.srtt_us as f64 / 1e3,
                st.active_paths,
                st.retransmissions,
                dialer.route_bytes(workloads[0].down),
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    for t in &tasks {
        t.abort();
    }
    conn.close(0, "lab done");
    srv.abort();
    Ok(HostResult {
        samples: samples.iter().map(|s| s.lock().unwrap().clone()).collect(),
        complete,
        route_bytes: dialer.route_bytes(workloads[0].down),
    })
}

/// Mbit/s of samples delivered up to `until`.
fn rate(samples: &[(f64, f64, usize)], until: f64) -> f64 {
    let first = samples.iter().map(|x| x.0).fold(f64::INFINITY, f64::min);
    let bytes: usize = samples.iter().filter(|x| x.1 <= until).map(|x| x.2).sum();
    if bytes == 0 {
        return 0.0;
    }
    bytes as f64 * 8.0 / (until - first) / 1e6
}

fn last(samples: &[(f64, f64, usize)]) -> f64 {
    samples.iter().map(|x| x.1).fold(0.0, f64::max)
}

async fn mp_run(
    sc: &MpScenario,
    variant: &str,
    conf: (u8, usize),
    down: bool,
    seed: u64,
) -> Result<MpResult> {
    let world = World::new(sc, seed);
    let workloads: Vec<Workload> = sc
        .workloads
        .iter()
        .map(|w| Workload { down, ..*w })
        .collect();
    let dom = dominant(&workloads);
    let occupancy: Arc<Mutex<Vec<f64>>> = Arc::default();
    let (up_q, down_q) = world.queues[0].clone();
    let (q, occ) = (if down { down_q } else { up_q }, occupancy.clone());
    let sampler = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let until = q.lock().unwrap().busy_until;
            let wait = until.saturating_duration_since(Instant::now());
            occ.lock().unwrap().push(wait.as_secs_f64() * 1e3);
        }
    });
    let main = run_host(
        world.clone(),
        workloads.clone(),
        variant,
        conf,
        42000,
        sc.limit_s,
    );
    let (host, rival) = if sc.rival {
        let other = run_host(
            world.clone(),
            vec![workloads[dom]],
            variant,
            (1, 0),
            43000,
            sc.limit_s,
        );
        let (a, b) = tokio::join!(main, other);
        (a?, Some(b?))
    } else {
        (main.await?, None)
    };
    sampler.abort();
    let mut occ = occupancy.lock().unwrap().clone();
    occ.sort_by(f64::total_cmp);

    let bulk = &host.samples[dom];
    // With a rival, only the time both were sending counts.
    let until = match &rival {
        Some(r) => last(bulk).min(last(&r.samples[0])),
        None => last(bulk),
    };
    let mut ends: Vec<f64> = host.samples.iter().flatten().map(|x| x.1).collect();
    ends.sort_by(f64::total_cmp);
    let mut waits: Vec<f64> = host.samples[0].iter().map(|x| (x.1 - x.0) * 1e3).collect();
    waits.sort_by(f64::total_cmp);
    let useful: usize = host.samples.iter().flatten().map(|x| x.2).sum();
    Ok(MpResult {
        complete: host.complete,
        capacity: world.capacity(sc),
        goodput: rate(bulk, until),
        rival_goodput: rival.map_or(0.0, |r| rate(&r.samples[0], until)),
        stall_ms: ends.windows(2).map(|w| w[1] - w[0]).fold(0.0, f64::max) * 1e3,
        p50_ms: pct(&waits, 0.50),
        p99_ms: pct(&waits, 0.99),
        overhead: host.route_bytes.iter().sum::<u64>() as f64 / useful.max(1) as f64,
        q_mean_ms: occ.iter().sum::<f64>() / occ.len().max(1) as f64,
        q_p95_ms: pct(&occ, 0.95),
        route_bytes: host.route_bytes,
    })
}

/// Mean and standard deviation.
fn spread(xs: impl Iterator<Item = f64>) -> (f64, f64) {
    let v: Vec<f64> = xs.collect();
    let m = v.iter().sum::<f64>() / v.len().max(1) as f64;
    let var = v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / v.len().max(1) as f64;
    (m, var.sqrt())
}

pub(super) fn main(arg: impl Fn(&str) -> Option<String>, down: bool) -> Result<()> {
    let variant = arg("--variant").unwrap_or_else(|| "default".into());
    let seeds: u64 = arg("--seeds").map_or(10, |s| s.parse().expect("--seeds"));
    let first = arg("--seed").map_or(1, |s| s.parse().expect("--seed"));
    let seeds = arg("--seed").map_or(first..=seeds, |_| first..=first);
    let filter = arg("--scenario").unwrap_or_default();
    let confs: Vec<(u8, usize)> = arg("--sockets")
        .unwrap_or_else(|| "1:0,1:1,2,4".into())
        .split(',')
        .map(|c| {
            let (n, r) = c.split_once(':').unwrap_or((c, "0"));
            (n.parse().expect("--sockets"), r.parse().expect("--sockets"))
        })
        .collect();
    let all = mp_scenarios();
    let selected: Vec<&MpScenario> = all.iter().filter(|s| s.name.contains(&filter)).collect();
    let mut jobs: Vec<(usize, usize, u64)> = Vec::new();
    for i in 0..selected.len() {
        for c in 0..confs.len() {
            jobs.extend(seeds.clone().map(|s| (i, c, s)));
        }
    }
    let next = AtomicU64::new(0);
    let results: Mutex<Vec<MpResult>> = Mutex::new(vec![MpResult::default(); jobs.len()]);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some(&(i, c, seed)) =
                    jobs.get(next.fetch_add(1, Ordering::Relaxed) as usize)
                {
                    let j = jobs.iter().position(|x| *x == (i, c, seed)).unwrap();
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .start_paused(true)
                        .build()
                        .unwrap();
                    match rt.block_on(mp_run(selected[i], &variant, confs[c], down, seed)) {
                        Ok(r) => results.lock().unwrap()[j] = r,
                        Err(e) => eprintln!("{} seed {seed}: {e:#}", selected[i].name),
                    }
                }
            });
        }
    });
    let results = results.into_inner().unwrap();
    println!("# adtp_lab --multipath variant={variant} seeds={seeds:?} down={down}");
    println!(
        "| scenario | sockets | done | goodput Mbps | min | % of capacity | rival Mbps | p50 ms | p99 ms | stall ms | overhead | queue mean/p95 ms | bytes per route % |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    let mut json = Vec::new();
    for (i, sc) in selected.iter().enumerate() {
        for (c, conf) in confs.iter().enumerate() {
            let rs: Vec<&MpResult> = jobs
                .iter()
                .zip(&results)
                .filter(|(j, _)| (j.0, j.1) == (i, c))
                .map(|(_, r)| r)
                .collect();
            let (good, sd) = spread(rs.iter().map(|r| r.goodput));
            let (used, used_sd) = spread(rs.iter().map(|r| 100.0 * r.goodput / r.capacity));
            let min = rs.iter().map(|r| r.goodput).fold(f64::INFINITY, f64::min);
            let avg = |f: fn(&MpResult) -> f64| spread(rs.iter().map(|r| f(r))).0;
            let total: u64 = rs.iter().flat_map(|r| &r.route_bytes).sum();
            let shares: Vec<String> = (0..sc.routes.len())
                .map(|k| {
                    let b: u64 = rs.iter().filter_map(|r| r.route_bytes.get(k)).sum();
                    format!("{:.0}", 100.0 * b as f64 / total.max(1) as f64)
                })
                .collect();
            let label = if conf.0 == 1 {
                format!("1 (route {})", conf.1)
            } else {
                conf.0.to_string()
            };
            println!(
                "| {} | {label} | {}/{} | {good:.1} ± {sd:.1} | {min:.1} | {used:.0} ± {used_sd:.0} | {:.1} | {:.1} | {:.1} | {:.0} | {:.3} | {:.1} / {:.1} | {} |",
                sc.name,
                rs.iter().filter(|r| r.complete).count(),
                rs.len(),
                avg(|r| r.rival_goodput),
                avg(|r| r.p50_ms),
                avg(|r| r.p99_ms),
                avg(|r| r.stall_ms),
                avg(|r| r.overhead),
                avg(|r| r.q_mean_ms),
                avg(|r| r.q_p95_ms),
                shares.join("/"),
            );
            for (seed, r) in rs.iter().enumerate() {
                json.push(format!(
                    "{{\"scenario\":\"{}\",\"variant\":\"{variant}\",\"down\":{down},\"sockets\":\"{}:{}\",\"seed\":{},\"complete\":{},\"capacity_mbps\":{},\"goodput_mbps\":{},\"rival_mbps\":{},\"p50_ms\":{},\"p99_ms\":{},\"stall_ms\":{},\"overhead\":{},\"q_mean_ms\":{},\"route_bytes\":{:?}}}",
                    sc.name, conf.0, conf.1, seed + 1, r.complete, json_f(r.capacity),
                    json_f(r.goodput), json_f(r.rival_goodput), json_f(r.p50_ms), json_f(r.p99_ms),
                    json_f(r.stall_ms), json_f(r.overhead), json_f(r.q_mean_ms), r.route_bytes
                ));
            }
        }
    }
    if let Some(path) = arg("--json") {
        std::fs::write(&path, format!("[\n{}\n]\n", json.join(",\n")))?;
    }
    Ok(())
}
