# vision-seed:           # Vision padding
#   packets: 2
#   regular-min: 8
#   regular-max: 16
#   long-min: 16
#   long-max: 32
#   delay-min-ms: 0
#   delay-max-ms: 1
#   interval-ms: 1
#   scheme: ['0=128-256', '1=256', 'stop=2']
tcp-congestion:
  algorithm: bbr         # bbr | brutal | system
  prefer: ebpf           # ebpf | kernel
  bbr-profile: standard  # conservative | standard | aggressive | insane
  warm-start: true
  ecn: auto
  # bbr-overrides:       # override values of the profile
  #   startup-pacing-gain: 3.0
  #   startup-cwnd-gain: 2.25
  #   drain-gain: 0.35
  #   cwnd-gain: 2.0
  #   probe-up-gain: 1.25
  #   probe-down-gain: 0.75
  #   full-bw-thresh: 1.25
  #   extra-acked-gain: 1.0
  #   full-bw-cnt: 3
  #   startup-loss-pct: 2
  #   loss-thresh-pct: 2
  #   min-rtt-win-ms: 10000
  #   probe-rtt-ms: 200
  #   cwnd-min-target: 4
  #   warm-cwnd-cap: 768
  #   warm-rx-cwnd-cap: 32
  #   warm-pacing-pct: 100
  #   warm-bdp-pct: 100
  #   warm-rounds: 1
  #   downgrade-pct: 75
  #   ecn-classic-cut-pct: 15
  #   ecn-factor-pct: 33
  #   ecn-thresh-pct: 50
# --- or use Brutal ---
# tcp-congestion:
#   algorithm: brutal
#   prefer: ebpf
#   brutal-rate: 100 Mbps
#   brutal-cwnd-gain: 2.0
