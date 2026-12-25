//! Decision cost of the recovery policies (wall clock, this machine).
//!
//! `cargo run --release -p calibox-adtp --example recovery_bench`
//!
//! The decision runs once per optimizer observation (about once per RTT), not per packet;
//! the per-packet figure divides by the packets of one RTT at the stated rate.

use calibox_adtp::ml_residual::infer_residual;
use calibox_adtp::recovery_model::{PriceBandit, RecoveryInput, plan};
use std::hint::black_box;
use std::time::Instant;

fn time_ns(iters: u32, mut f: impl FnMut(u32)) -> f64 {
    for i in 0..iters / 10 {
        f(i);
    }
    let t = Instant::now();
    for i in 0..iters {
        f(i);
    }
    t.elapsed().as_nanos() as f64 / f64::from(iters)
}

fn main() {
    let iters = 2_000_000;
    let plan_ns = time_ns(iters, |i| {
        let input = RecoveryInput {
            p: 0.01 + f64::from(i % 97) * 0.002,
            l_burst: 1.0 + f64::from(i % 5) * 0.5,
            pkts_per_arq: 4.0 + f64::from(i % 61),
            backlogged: false,
            headroom: f64::INFINITY,
            overhead_price: 0.25,
            y_cap: 0.65,
        };
        black_box(plan(black_box(&input)));
    });
    let mut bandit = PriceBandit::new();
    let bandit_ns = time_ns(iters, |i| {
        bandit.observe(black_box(f64::from(i % 13) * 0.1));
        black_box(bandit.multiplier());
    });
    // Feature means of the MLP's training set: out-of-distribution inputs return early.
    let base: [f32; 12] = [
        0.0025, 0.1106, 0.1079, 0.1164, 0.0151, 0.2675, 0.0853, 0.0051, 0.7021, 0.7559, 0.0541,
        0.3163,
    ];
    assert!(infer_residual(&base) != (0.0, 0.0));
    let mut feats = base;
    let mut full = 0u32;
    let mlp_ns = time_ns(iters, |i| {
        let k = (i % 12) as usize;
        feats[k] = base[k] + (i % 7) as f32 * 0.001;
        let out = infer_residual(black_box(&feats));
        full += u32::from(out != (0.0, 0.0));
        black_box(out);
    });
    assert!(
        full > iters,
        "MLP benchmark inputs fell out of distribution"
    );
    // 20 Mbit/s of 1200-byte packets over a 40 ms RTT: packets per decision.
    let pkts = 20e6 / 8.0 / 1200.0 * 0.040;
    println!("| policy step | ns / decision | ns / packet at 20 Mbit/s, 40 ms RTT |");
    println!("|---|---|---|");
    for (name, ns) in [
        ("delay-model plan (40 candidates)", plan_ns),
        ("online: bandit update + plan", bandit_ns + plan_ns),
        ("neural: MLP 12-48-24-2 + plan", mlp_ns + plan_ns),
        ("MLP inference alone", mlp_ns),
    ] {
        println!("| {name} | {ns:.0} | {:.2} |", ns / pkts);
    }
}
