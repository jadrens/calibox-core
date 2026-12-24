//! Sliding-window FEC speed on one thread, without a network.
//!
//! `cargo run --release -p calibox-adtp --example fec_codec_bench`
//!
//! Each window has K source packets and emits R overlapping repairs. "encode" is everything
//! the sender does for K packets, "decode" everything the receiver does when R evenly spaced
//! source packets are lost, "clean" when none is. Figures are per source packet: the median
//! of 15 rounds, and the fastest.

use std::hint::black_box;
use std::time::{Duration, Instant};

use calibox_adtp::SimdMode;
use calibox_adtp::clock::Instant as ClockInstant;
use calibox_adtp::fec::{FecDecoder, FecEncoder, FecRepair};

const SIZE: usize = 1200;

/// Nanoseconds per call of `f`: median and minimum of 15 rounds of about 40 ms.
fn time(mut f: impl FnMut()) -> (f64, f64) {
    let mut n = 1u32;
    loop {
        let t = Instant::now();
        (0..n).for_each(|_| f());
        if t.elapsed() > Duration::from_millis(40) {
            break;
        }
        n *= 2;
    }
    let mut r: Vec<f64> = (0..15)
        .map(|_| {
            let t = Instant::now();
            (0..n).for_each(|_| f());
            t.elapsed().as_nanos() as f64 / f64::from(n)
        })
        .collect();
    r.sort_by(f64::total_cmp);
    (r[7], r[0])
}

fn encode(enc: &mut FecEncoder, base: u64, src: &[Vec<u8>], now: ClockInstant) -> Vec<FecRepair> {
    let mut out = Vec::new();
    for (i, p) in src.iter().enumerate() {
        enc.push(base + i as u64, p, now);
        while let Some(rep) = enc.next_repair() {
            out.push(rep);
        }
    }
    out
}

fn main() {
    let now = ClockInstant::now();
    println!("| simd | K+R | step | ns/packet (median) | ns/packet (best) | MB/s (median) |");
    println!("|---|---|---|---:|---:|---:|");
    for (simd, k, r) in [
        (SimdMode::Auto, 8, 1),
        (SimdMode::Auto, 16, 1),
        (SimdMode::Auto, 16, 4),
        (SimdMode::Auto, 32, 8),
        (SimdMode::Auto, 64, 16),
        (SimdMode::Scalar, 16, 4),
    ] {
        let src: Vec<Vec<u8>> = (0..k)
            .map(|i| (0..SIZE).map(|j| (i * 31 + j * 7 + i * j) as u8).collect())
            .collect();
        let encoder = || FecEncoder::new(k as u8, (r * 10_000 / k) as u16, simd);
        let mut enc = encoder();
        assert_eq!(encode(&mut enc, 0, &src, now).len(), r, "{simd:?} {k}+{r}");
        let mut base = k as u64 + 8;
        let enc_t = time(|| {
            // Repairs take packet numbers too, so the next batch starts after a gap.
            black_box(encode(&mut enc, base, black_box(&src), now));
            base += (k + r) as u64;
        });

        // Warm up one full window, then capture 64 steady-state windows.
        let blocks: Vec<(u64, Vec<FecRepair>)> = {
            let mut e = encoder();
            encode(&mut e, 0, &src, now);
            (0..64)
                .map(|_| {
                    let at = e.next_sn();
                    (at, encode(&mut e, at, &src, now))
                })
                .collect()
        };
        let decode = |lost: usize| {
            assert!(blocks.iter().all(|(_, repairs)| repairs.len() == r));
            let t = time(|| {
                let mut dec = FecDecoder::new(simd);
                for (i, p) in src.iter().enumerate() {
                    dec.on_source(i as u64, i as u64, p);
                }
                let mut back = 0;
                for (at, repairs) in &blocks {
                    for (i, p) in src.iter().enumerate() {
                        if lost > 0 && i % (k / lost) == 0 {
                            continue;
                        }
                        let sn = at + i as u64;
                        back += dec.on_source(sn, sn, p).len();
                    }
                    for q in repairs {
                        back += dec.on_repair(q).len();
                    }
                }
                assert_eq!(back, lost * blocks.len());
            });
            let n = blocks.len() as f64;
            (t.0 / n, t.1 / n)
        };
        for (step, (med, best)) in [
            ("encode", enc_t),
            ("decode", decode(r)),
            ("clean", decode(0)),
        ] {
            let (med, best) = (med / k as f64, best / k as f64);
            println!(
                "| {simd:?} | {k}+{r} | {step} | {med:.0} | {best:.0} | {:.0} |",
                SIZE as f64 / med * 1000.0
            );
        }
    }
}
