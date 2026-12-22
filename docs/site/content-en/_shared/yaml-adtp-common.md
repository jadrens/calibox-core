cipher: none                    # none | auto | auto-fast | aes-128-gcm | chacha20-poly1305 | ...
mode: fec                       # fec | retransmit
dial: 0                         # -100 to 100
startup: normal                 # conservative | normal | aggressive | insane
# startup-overrides:
#   initial-cwnd-kib: 32
#   initial-pacing-mib-s: 80
#   ack-growth-percent: 150
#   warm-cap-kib: 1024
#   probe-limit-percent: 110
#   fec-warm-percent: 90        # fec-* needs mode: fec
#   fec-reopen-percent: 120
#   fec-slow-percent: 65
#   fec-slow-delay-us: 3000
#   fec-max-rounds: 12
#   fec-validation-rounds: 3
#   fec-validation-growth-percent: 20
#   fec-validation-cap-percent: 120
#   # retx-warm-percent: 80     # retx-* needs mode: retransmit
#   # retx-warm-bdp-percent: 90
#   # retx-warm-cap-mb-s: 100
#   # retx-pacing-gain-percent: 250
#   # retx-cwnd-gain-percent: 220
#   # retx-progress-percent: 115
#   # retx-stall-rounds: 4
#   # retx-flight-limit-percent: 150
#   # retx-early-brake: true
fec:                            # only with mode: fec
  codec: rlc-gf256              # rlc-gf256 | rs-block | xor-tail | none
  policy: auto                  # auto | fixed | off
  max-window: 32
  recovery: analytic            # analytic | legacy | delay-model | online | neural
  overhead-price-milli: 250
  exogenous-delay-filter: true
  # fixed-redundancy-bps: 2000  # only with policy: fixed
  # fixed-k: 10                 # only with rs-block and fixed
  # fixed-m: 3
# congestion:                   # only with mode: retransmit
#   algo: auto                  # auto | bbr3 | copa | brutal-guarded | brutal
#   warm-start: true
#   rx-warm-start: true
#   ml-startup: false
#   up-bps: 13107200
#   down-bps: 26214400
#   guard-delay-ms: 45
mtu:
  initial: 1380
  max: 1460
# ebpf-iface: eth0              # only with adtp-ftcp-mimic
# ebpf-object: built-in
# tun-name: adtp0               # only with adtp-ftcp-tun
# tun-ip: '100.127.250.1/30'
max-streams: 256
max-datagram-size: 1200
keepalive-interval-sec: 15
idle-timeout-sec: 120
path-cache-capacity: 256
path-cache-ttl-secs: 1800
algo-switch-caps: 7
supported-versions: [1]
# perf:                         # follows the global perf by default
#   profile: balanced           # low-memory | balanced | max-throughput
#   conn-window: 4194304
#   stream-window: 1048576
#   fec-max-window: 32
#   replay-window-packets: 2048
#   slab-pool-bytes: 2097152
#   gf256-fec: auto             # auto | scalar | simd
#   checksum: auto
