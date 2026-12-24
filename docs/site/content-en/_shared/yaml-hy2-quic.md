# quic:                                     # Congestion control and windows
#   congestion: bbr                         # bbr | cubic | reno | brutal | force-brutal. Default: bbr
#   bbr-profile: standard                   # Only with bbr: standard | aggressive | conservative. Default: standard
#   # brutal:                               # Only with brutal and force-brutal
#   #   up: 64 Mbps                         # Rate to send at. Required with force-brutal
#   #   down: 32 Mbps                       # Rate the peer may send at
#   #   disable-loss-compensation: false    # Do not send faster to make up for loss. Default: false
#   # cwnd: 32                              # Initial window in packets, 4-20000, not with brutal
#   # udp-mtu: 1350                         # 1200-1452. Default: found automatically
#   init-stream-receive-window: 0           # Bytes, at least 16384. Default: 0, automatic
#   max-stream-receive-window: 0            # Default: 0
#   init-connection-receive-window: 0       # Default: 0
#   max-connection-receive-window: 0        # Default: 0
#   max-idle-timeout: 30                    # Seconds, 4-120. Default: 30
#   keep-alive-period: 0                    # Seconds, 2-60. Default: 0, off
#   max-incoming-streams: 100               # Streams the peer may open, at least 8. Default: 100
#   disable-path-mtu-discovery: false       # Default: false
#   disable-gso: false                      # Default: false
