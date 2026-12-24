//! FEC codec speed on one thread, without a network.
//!
//! `cargo run --release -p calibox-adtp --example fec_codec_bench`
//!
//! Each block has K source packets and R repairs. "encode" is everything the sender does for
//! the block, "decode" everything the receiver does when R source packets are lost, "clean"
//! when none is. Figures are per source packet: the median of 15 rounds, and the fastest.

use std::hint::black_box;
use std::time::{Duration, Instant};

use calibox_adtp::fec::{FecDecoder, FecEncoder, FecRepairOutput};
use calibox_adtp::{FecCodec, SimdMode};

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

fn encode(enc: &mut FecEncoder, base: u64, src: &[Vec<u8>]) -> Vec<FecRepairOutput> {
    let mut out = Vec::new();
    for (i, p) in src.iter().enumerate() {
        out.extend(enc.on_source_packet(base + i as u64, p));
    }
    out
}

fn main() {
    println!("| codec | K+R | step | ns/packet (median) | ns/packet (best) | MB/s (median) |");
    println!("|---|---|---|---:|---:|---:|");
    for (codec, simd, k, r) in [
        (FecCodec::RlcGf256, SimdMode::Auto, 16, 1),
        (FecCodec::RlcGf256, SimdMode::Auto, 16, 4),
        (FecCodec::RlcGf256, SimdMode::Auto, 32, 8),
        (FecCodec::RlcGf256, SimdMode::Scalar, 16, 4),
        (FecCodec::RsBlock, SimdMode::Auto, 16, 4),
        (FecCodec::RsBlock, SimdMode::Auto, 32, 8),
        (FecCodec::XorTail, SimdMode::Auto, 8, 1),
    ] {
        let src: Vec<Vec<u8>> = (0..k)
            .map(|i| (0..SIZE).map(|j| (i * 31 + j * 7 + i * j) as u8).collect())
            .collect();
        let encoder = || {
            let window = if codec == FecCodec::XorTail { 8 } else { 32 };
            let mut e = FecEncoder::new(1, codec, window, (r * 10_000 / k) as u16, simd);
            e.set_target_block_k(k);
            if codec == FecCodec::RsBlock {
                e.set_rs_params(k as u8, r as u8);
            }
            e
        };
        let mut enc = encoder();
        assert_eq!(encode(&mut enc, 0, &src).len(), r, "{codec:?} {k}+{r}");
        let mut base = k as u64 + 8;
        let enc_t = time(|| {
            // Repairs take packet numbers too, so the next block starts after a gap.
            black_box(encode(&mut enc, base, black_box(&src)));
            base += (k + r) as u64;
        });

        // One long run of blocks, so that the decoder is in its steady state.
        let blocks: Vec<(u64, Vec<FecRepairOutput>)> = {
            let mut e = encoder();
            (0..64)
                .map(|b| {
                    let at = 1 + b * (k + r) as u64;
                    (at, encode(&mut e, at, &src))
                })
                .collect()
        };
        let decode = |lost: usize| {
            assert!(blocks.iter().all(|(_, repairs)| repairs.len() == r));
            let t = time(|| {
                let mut dec = FecDecoder::new(1, simd, 128);
                let mut back = 0;
                for (at, repairs) in &blocks {
                    for (i, p) in src.iter().enumerate().skip(lost) {
                        back += dec.on_source_packet(at + i as u64, p).len();
                    }
                    for q in repairs {
                        back += dec
                            .on_repair_packet(
                                q.codec,
                                q.base_pn,
                                q.window_len,
                                q.repair_meta,
                                &q.repair_payload,
                            )
                            .len();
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
                "| {codec:?} {simd:?} | {k}+{r} | {step} | {med:.0} | {best:.0} | {:.0} |",
                SIZE as f64 / med * 1000.0
            );
        }
    }
}
