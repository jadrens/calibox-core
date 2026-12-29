//! One bounded decision after the first ACK train. No per-packet neural inference.
#![allow(clippy::excessive_precision)]

use crate::cc::INITIAL_CWND_BYTES;

#[derive(Default, Clone, Copy, PartialEq, Debug)]
pub(crate) enum Profile {
    #[default]
    Base,
    Careful,
    Fast,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Careful => "careful",
            Self::Fast => "fast",
        }
    }

    pub fn growth_quarters(self) -> u64 {
        match self {
            Self::Base => 7,
            Self::Careful => 5,
            Self::Fast => 10,
        }
    }

    pub fn ceiling(self, limit: u64) -> u64 {
        match self {
            Self::Careful => limit * 94 / 100,
            Self::Base | Self::Fast => limit,
        }
    }
}

#[derive(Default)]
pub(crate) struct Advisor {
    pub profile: Profile,
    done: bool,
    pub inactive: bool,
    acks: u32,
    lost: u64,
    max_queue: u64,
}

impl Advisor {
    pub fn observe(
        &mut self,
        rtt: u64,
        train: u64,
        limit: Option<u64>,
        acked: u64,
        lost: u64,
        queue: u64,
    ) {
        if self.done {
            return;
        }
        self.lost = self.lost.saturating_add(lost);
        self.max_queue = self.max_queue.max(queue);
        self.acks += u32::from(acked > 0);
        if train < INITIAL_CWND_BYTES / 2 && self.acks < 20 {
            return;
        }
        self.done = true;
        let Some(rate) = limit else { return };
        if !(8_000..=300_000).contains(&rtt)
            || !(500_000..=50_000_000).contains(&rate)
            || !(3..=19).contains(&self.acks)
            || train > INITIAL_CWND_BYTES
            || self.lost > 3000
            || self.max_queue > rtt / 3
        {
            return;
        }
        let features = [
            (rtt as f32 / 64_000.).log2(),
            (rate as f32 / 8_000_000.).log2(),
            self.acks as f32 / 10.,
            self.max_queue as f32 / rtt as f32,
            self.lost as f32 / 1500.,
        ];
        #[cfg(feature = "retx-ml-lab")]
        if let Ok(action) = std::env::var("ADTP_LAB_PROFILE") {
            eprintln!("TRAIN {features:?}");
            self.profile = match action.as_str() {
                "fast" => Profile::Fast,
                "careful" => Profile::Careful,
                _ => Profile::Base,
            };
            return;
        }
        self.profile = predict(features);
    }
}

struct Model {
    input: [[f32; 5]; 8],
    bias: [f32; 8],
    output: [[f32; 8]; 2],
    offset: [f32; 2],
}

include!("retx_weights.rs");

fn dot<const N: usize>(a: &[f32; N], b: &[f32; N]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn predict(mut x: [f32; 5]) -> Profile {
    for (i, v) in x.iter_mut().enumerate() {
        if !v.is_finite() {
            return Profile::Base;
        }
        *v = ((*v - MEAN[i]) * SCALE[i]).clamp(-3., 3.);
    }
    // Conservative lower envelope of independently fitted utility deltas.
    let mut low = [f32::INFINITY; 2];
    for model in &MODELS {
        let hidden = std::array::from_fn(|i| (dot(&model.input[i], &x) + model.bias[i]).tanh());
        for (i, score) in low.iter_mut().enumerate() {
            *score = score.min(dot(&model.output[i], &hidden) + model.offset[i]);
        }
    }
    if low[0] > THRESHOLD && low[0] >= low[1] {
        Profile::Careful
    } else if low[1] > THRESHOLD {
        Profile::Fast
    } else {
        Profile::Base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inference_and_fallback() {
        assert_eq!(predict([1.45699, 0.90248, 1., 0.00441, 0.]), Profile::Fast);
        assert_eq!(predict([f32::NAN; 5]), Profile::Base);
        let mut model = Advisor::default();
        for i in 0..10 {
            model.observe(175_000, i * 1400, Some(15_000_000), 1400, 0, 800);
        }
        assert_eq!(model.profile, Profile::Fast);
        model.observe(80_000, 20_000, None, 1400, 9000, 100_000);
        assert_eq!(
            model.profile,
            Profile::Fast,
            "only one inference per connection"
        );
    }

    #[test]
    fn reject_sparse_or_ambiguous_trains() {
        for (rtt, limit, lost, queue) in [
            (1000, Some(15_000_000), 0, 0),
            (175_000, None, 0, 0),
            (175_000, Some(15_000_000), 4000, 0),
            (175_000, Some(15_000_000), 0, 70_000),
        ] {
            let mut model = Advisor::default();
            for i in 0..10 {
                model.observe(rtt, i * 1400, limit, 1400, lost, queue);
            }
            assert!(model.done);
            assert_eq!(model.profile, Profile::Base);
        }
    }
}
