mode: fec                             # fec | retransmit．默认：fec
dial: 0                               # -100 减少丢包，100 提高速度，仅用于 fec．默认：0
startup: normal                       # conservative | normal | aggressive | insane．默认：normal
startup-overrides:                    # 单独覆盖档位中的参数，此处为 normal 的值
  initial-cwnd-kib: 24                # 6-1024
  initial-pacing-mib-s: 64            # 1-1024
  ack-growth-percent: 175             # 1-800
  warm-cap-kib: 512                   # 6-32768，不小于 initial-cwnd-kib
  probe-limit-percent: 100            # 0-400，0 表示不限制
  fec-warm-percent: 85                # 1-100．fec-* 仅用于 mode: fec
  fec-reopen-percent: 115             # 100-400
  fec-slow-percent: 70                # 1-100
  fec-slow-delay-us: 2500             # 1-15000
  fec-max-rounds: 10                  # 1-64
  fec-validation-rounds: 2            # 1-8
  fec-validation-growth-percent: 25   # 0-100
  fec-validation-cap-percent: 115     # 100-200
  # retx-warm-percent: 100            # 1-100．retx-* 仅用于 mode: retransmit
  # retx-warm-bdp-percent: 67         # 1-200
  # retx-warm-cap-mb-s: 64            # 1-1024
  # retx-pacing-gain-percent: 277     # 100-800
  # retx-cwnd-gain-percent: 289       # 100-800
  # retx-progress-percent: 125        # 101-200
  # retx-stall-rounds: 3              # 1-32
  # retx-flight-limit-percent: 0      # 0-800，0 表示不限制
  # retx-early-brake: false           # true | false
fec:                                  # 仅用于 mode: fec
  codec: rlc-gf256                    # rlc-gf256 | rs-block | xor-tail | none．默认：rlc-gf256
  policy: auto                        # auto | fixed | off．默认：auto
  max-window: 32                      # 1-64．默认：32
  recovery: analytic                  # analytic | legacy | delay-model | online | neural．默认：analytic
  overhead-price-milli: 250           # 越大冗余越少．默认：250
  exogenous-delay-filter: true        # 忽略与发送无关的时延．默认：true
  fixed-redundancy-bps: 2000          # 用于 policy: fixed．0-10000，100 为 1%．默认：2000
  fixed-k: 10                         # 数据包数，用于 rs-block 与 fixed．默认：10
  fixed-m: 3                          # 修复包数，k + m 最大 64．默认：3
# congestion:                         # 仅用于 mode: retransmit
#   algo: auto                        # auto | bbr3 | copa | brutal-guarded | brutal．默认：auto
#   warm-start: true                  # 使用发送历史．默认：true
#   rx-warm-start: true               # 参考接收历史．默认：true
#   ml-startup: false                 # 不能与 startup-overrides 同用．默认：false
#   up-bps: 13107200                  # 字节每秒，用于 brutal*．默认：13107200
#   down-bps: 26214400                # 字节每秒，用于 brutal*．默认：26214400
#   guard-delay-ms: 45                # 用于 brutal-guarded，1-5000．默认：45
max-rate-bps: 0                       # 发送速率上限，字节每秒，0 表示不限制．默认：0
stream-recovery: arq                  # arq 或 coded（实验功能，两端都要设置）．默认：arq
mtu:                                  # ADTP 的包长
  initial: 1380                       # 至少 1200．默认：1380
  max: 1460                           # 最大 9000．默认：1460
# ebpf-iface: eth0                    # 仅用于 adtp-ftcp-mimic．默认：按路由选择
# ebpf-object: built-in               # 仅用于 adtp-ftcp-mimic．默认：built-in
# tun-name: adtp0                     # 仅用于 adtp-ftcp-tun．默认：自动选择
# tun-ip: '100.127.250.1/30'          # 仅用于 adtp-ftcp-tun．默认：空闲的 100.127.x.1/30
max-streams: 256                      # 每个连接的流数．默认：256
max-datagram-size: 1200               # 字节．默认：1200
keepalive-interval-sec: 15            # 5-120．默认：15
idle-timeout-sec: 120                 # 不小于 keepalive-interval-sec．默认：120
path-cache-capacity: 256              # 记住的对端数，0 表示关闭．默认：256
path-cache-ttl-secs: 1800             # 默认：1800
algo-switch-caps: 7                   # 可协商算法的位掩码．默认：7
supported-versions: [1]               # 默认：[1]
# perf:                               # 本节点的内存设置．默认：全局 perf
#   profile: balanced                 # low-memory | balanced | max-throughput
#   conn-window: 4194304              # 字节，至少 65536
#   stream-window: 1048576            # 字节，16384 至 conn-window
#   fec-max-window: 32                # 1-64
#   replay-window-packets: 2048       # 至少 64
#   slab-pool-bytes: 2097152          # 字节
#   gf256-fec: auto                   # auto | scalar | simd
#   checksum: auto                    # auto | scalar | simd
