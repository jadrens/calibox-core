#   prefer: ebpf                        # ebpf | kernel, the other one is the fallback. Default: ebpf
#   bbr-profile: standard               # conservative | standard | aggressive | insane. Default: standard
#   warm-start: true                    # Start from the rate learned earlier. Default: true
#   ecn: auto                           # React to ECN marks: auto | off. Default: auto
#   bbr-overrides:                      # Replaces single values of the profile, here those of standard
#     startup-pacing-gain: 2.77         # Above 0, up to 16
#     startup-cwnd-gain: 2.0            # Above 0, up to 16
#     drain-gain: 0.347                 # Above 0, up to 16
#     cwnd-gain: 2.0                    # Above 0, up to 16
#     probe-up-gain: 1.25               # Above 0, up to 16
#     probe-down-gain: 0.91             # Above 0, up to 16
#     full-bw-thresh: 1.25              # Growth that keeps startup going
#     extra-acked-gain: 1.0             # 0-16
#     full-bw-cnt: 3                    # Rounds without growth that end startup, 1-255
#     startup-loss-pct: 2               # Loss that ends startup, 0-100
#     loss-thresh-pct: 2                # Loss that ends a probe, 0-100
#     min-rtt-win-ms: 10000             # Window of the minimum RTT, 1-3600000
#     probe-rtt-ms: 200                 # Length of ProbeRTT, 0-60000
#     cwnd-min-target: 4                # Smallest window in packets, 1-65535
#     warm-cwnd-cap: 384                # Warm start cap in packets. 0 removes it
#     warm-rx-cwnd-cap: 32              # The same with receive history only. 0 turns it off
#     warm-pacing-pct: 100              # 0-1000
#     warm-bdp-pct: 100                 # 0-1000
#     warm-rounds: 4                    # Longest warm start in rounds, 0-255
#     downgrade-pct: 75                 # Delivery ratio that lowers the learned rate, 0-100
#     ecn-classic-cut-pct: 15           # 0-90. ecn-* not with ecn: off
#     ecn-factor-pct: 33                # 0-100
#     ecn-thresh-pct: 50                # 0-100
#   # brutal-rate: 100 Mbps             # Required with brutal, not possible otherwise
#   # brutal-cwnd-gain: 2.0             # Only with brutal, 0.5-8.0. Default: 2.0
