quic:
  congestion: bbr                # bbr | cubic | reno | brutal | force-brutal
  bbr-profile: standard          # standard | aggressive | conservative
  # brutal:                      # 仅用于 brutal 与 force-brutal
  #   up: 64 Mbps
  #   down: 32 Mbps
  #   disable-loss-compensation: false
  # cwnd: 32
  # udp-mtu: 1350
  init-stream-receive-window: 0  # 0 表示默认值
  max-stream-receive-window: 0
  init-connection-receive-window: 0
  max-connection-receive-window: 0
  max-idle-timeout: 30
  keep-alive-period: 10
  max-incoming-streams: 128
  disable-path-mtu-discovery: false
  disable-gso: false
