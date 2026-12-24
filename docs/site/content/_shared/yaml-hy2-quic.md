# quic:                                     # 拥塞控制与窗口
#   congestion: bbr                         # bbr | cubic | reno | brutal | force-brutal．默认：bbr
#   bbr-profile: standard                   # 仅用于 bbr：standard | aggressive | conservative．默认：standard
#   # brutal:                               # 仅用于 brutal 与 force-brutal
#   #   up: 64 Mbps                         # 发送速率．使用 force-brutal 时必填
#   #   down: 32 Mbps                       # 允许对端发送的速率
#   #   disable-loss-compensation: false    # 不因丢包而提高发送速率．默认：false
#   # cwnd: 32                              # 初始窗口的包数，4-20000，不用于 brutal
#   # udp-mtu: 1350                         # 1200-1452．默认：自动探测
#   init-stream-receive-window: 0           # 字节，至少 16384．默认：0，自动
#   max-stream-receive-window: 0            # 默认：0
#   init-connection-receive-window: 0       # 默认：0
#   max-connection-receive-window: 0        # 默认：0
#   max-idle-timeout: 30                    # 秒，4-120．默认：30
#   keep-alive-period: 0                    # 秒，2-60．默认：0，关闭
#   max-incoming-streams: 100               # 对端可以打开的流数，至少 8．默认：100
#   disable-path-mtu-discovery: false       # 默认：false
#   disable-gso: false                      # 默认：false
