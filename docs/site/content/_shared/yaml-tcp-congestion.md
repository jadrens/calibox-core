#   prefer: ebpf                        # ebpf | kernel，另一个作为后备．默认：ebpf
#   bbr-profile: standard               # conservative | standard | aggressive | insane．默认：standard
#   warm-start: true                    # 从学到的历史速率开始．默认：true
#   ecn: auto                           # 对 ECN 标记的响应：auto | off．默认：auto
#   bbr-overrides:                      # 单独覆盖档位中的参数，此处为 standard 的值
#     startup-pacing-gain: 2.77         # 大于 0，最大 16
#     startup-cwnd-gain: 2.0            # 大于 0，最大 16
#     drain-gain: 0.347                 # 大于 0，最大 16
#     cwnd-gain: 2.0                    # 大于 0，最大 16
#     probe-up-gain: 1.25               # 大于 0，最大 16
#     probe-down-gain: 0.91             # 大于 0，最大 16
#     full-bw-thresh: 1.25              # 维持 startup 所需的增长倍率
#     extra-acked-gain: 1.0             # 0-16
#     full-bw-cnt: 3                    # 连续无增长多少轮后退出 startup，1-255
#     startup-loss-pct: 2               # 退出 startup 的丢包率，0-100
#     loss-thresh-pct: 2                # 结束探测的丢包率，0-100
#     min-rtt-win-ms: 10000             # 最小 RTT 的统计窗口，1-3600000
#     probe-rtt-ms: 200                 # ProbeRTT 的时长，0-60000
#     cwnd-min-target: 4                # 最小窗口的包数，1-65535
#     warm-cwnd-cap: 384                # 热启动窗口上限的包数，0 表示不限制
#     warm-rx-cwnd-cap: 32              # 只有接收历史时的上限，0 表示关闭
#     warm-pacing-pct: 100              # 0-1000
#     warm-bdp-pct: 100                 # 0-1000
#     warm-rounds: 4                    # 热启动最多维持的轮数，0-255
#     downgrade-pct: 75                 # 调低历史速率的送达比例，0-100
#     ecn-classic-cut-pct: 15           # 0-90．ecn-* 不能与 ecn: off 同用
#     ecn-factor-pct: 33                # 0-100
#     ecn-thresh-pct: 50                # 0-100
#   # brutal-rate: 100 Mbps             # 使用 brutal 时必填，否则不能填写
#   # brutal-cwnd-gain: 2.0             # 仅用于 brutal，0.5-8.0．默认：2.0
