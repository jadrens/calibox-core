mode: fec                             # fec | retransmit. Default: fec
dial: 0                               # -100 less loss, 100 more speed, fec only. Default: 0
startup: normal                       # conservative | normal | aggressive | insane. Default: normal
startup-overrides:                    # Replaces single values of the preset, here those of normal
  initial-cwnd-kib: 24                # 6-1024
  initial-pacing-mib-s: 64            # 1-1024
  ack-growth-percent: 175             # 1-800
  warm-cap-kib: 512                   # 6-32768, at least initial-cwnd-kib
  probe-limit-percent: 100            # 0-400, 0 is no limit
  fec-warm-percent: 85                # 1-100. fec-* only with mode: fec
  fec-reopen-percent: 115             # 100-400
  fec-slow-percent: 70                # 1-100
  fec-slow-delay-us: 2500             # 1-15000
  fec-max-rounds: 10                  # 1-64
  fec-validation-rounds: 2            # 1-8
  fec-validation-growth-percent: 25   # 0-100
  fec-validation-cap-percent: 115     # 100-200
  # retx-warm-percent: 100            # 1-100. retx-* only with mode: retransmit
  # retx-warm-bdp-percent: 67         # 1-200
  # retx-warm-cap-mb-s: 64            # 1-1024
  # retx-pacing-gain-percent: 277     # 100-800
  # retx-cwnd-gain-percent: 289       # 100-800
  # retx-progress-percent: 125        # 101-200
  # retx-stall-rounds: 3              # 1-32
  # retx-flight-limit-percent: 0      # 0-800, 0 is no limit
  # retx-early-brake: false           # true | false
fec:                                  # Only with mode: fec
  codec: rlc-gf256                    # rlc-gf256 | rs-block | xor-tail | none. Default: rlc-gf256
  policy: auto                        # auto | fixed | off. Default: auto
  max-window: 32                      # 1-64. Default: 32
  recovery: analytic                  # analytic | legacy | delay-model | online | neural. Default: analytic
  overhead-price-milli: 250           # Higher sends less redundancy. Default: 250
  exogenous-delay-filter: true        # Ignore delay that is not caused by sending. Default: true
  fixed-redundancy-bps: 2000          # For policy: fixed. 0-10000, 100 is 1%. Default: 2000
  fixed-k: 10                         # Data packets, for rs-block and fixed. Default: 10
  fixed-m: 3                          # Repair packets, k + m up to 64. Default: 3
# congestion:                         # Only with mode: retransmit
#   algo: auto                        # auto | bbr3 | copa | brutal-guarded | brutal. Default: auto
#   warm-start: true                  # Use the send history. Default: true
#   rx-warm-start: true               # Use the receive history as a hint. Default: true
#   ml-startup: false                 # Not with startup-overrides. Default: false
#   up-bps: 13107200                  # Bytes per second, for brutal*. Default: 13107200
#   down-bps: 26214400                # Bytes per second, for brutal*. Default: 26214400
#   guard-delay-ms: 45                # For brutal-guarded, 1-5000. Default: 45
max-rate-bps: 0                       # Ceiling of the sending rate in bytes per second, 0 is none. Default: 0
stream-recovery: arq                  # arq, or coded (experimental, needs both ends). Default: arq
mtu:                                  # Packet size of ADTP
  initial: 1380                       # At least 1200. Default: 1380
  max: 1460                           # Up to 9000. Default: 1460
# ebpf-iface: eth0                    # Only adtp-ftcp-mimic. Default: found from the routes
# ebpf-object: built-in               # Only adtp-ftcp-mimic. Default: built-in
# tun-name: adtp0                     # Only adtp-ftcp-tun. Default: chosen automatically
# tun-ip: '100.127.250.1/30'          # Only adtp-ftcp-tun. Default: a free 100.127.x.1/30
max-streams: 256                      # Streams per connection. Default: 256
max-datagram-size: 1200               # Bytes. Default: 1200
keepalive-interval-sec: 15            # 5-120. Default: 15
idle-timeout-sec: 120                 # At least keepalive-interval-sec. Default: 120
path-cache-capacity: 256              # Remembered peers, 0 turns it off. Default: 256
path-cache-ttl-secs: 1800             # Default: 1800
algo-switch-caps: 7                   # Bit mask of algorithms to negotiate. Default: 7
supported-versions: [1]               # Default: [1]
# perf:                               # Memory of this node. Default: the global perf
#   profile: balanced                 # low-memory | balanced | max-throughput
#   conn-window: 4194304              # Bytes, at least 65536
#   stream-window: 1048576            # Bytes, 16384 to conn-window
#   fec-max-window: 32                # 1-64
#   replay-window-packets: 2048       # At least 64
#   slab-pool-bytes: 2097152          # Bytes
#   gf256-fec: auto                   # auto | scalar | simd
#   checksum: auto                    # auto | scalar | simd
