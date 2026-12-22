quic:
  congestion: bbr                # bbr | cubic | reno | brutal | force-brutal
  bbr-profile: standard          # standard | aggressive | conservative
  # brutal:                      # only with brutal and force-brutal
  #   up: 64 Mbps
  #   down: 32 Mbps
  #   disable-loss-compensation: false
  # cwnd: 32
  # udp-mtu: 1350
  init-stream-receive-window: 0  # 0 uses the default
  max-stream-receive-window: 0
  init-connection-receive-window: 0
  max-connection-receive-window: 0
  max-idle-timeout: 30
  keep-alive-period: 10
  max-incoming-streams: 128
  disable-path-mtu-discovery: false
  disable-gso: false
