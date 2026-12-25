# psk: '<PSK>'                        # 32 bytes in hex or Base64. Required unless cipher is none
# sni: www.example.com                # Server name of the disguise. Only adtp-udp-quic, required there
# server-addr: '192.0.2.20:8443'      # Connect to this address instead of server and port
# bind-addr: '192.0.2.10:0'           # Local address and port. Default: chosen by the OS
enable-zero-rtt: true                 # Send data in the first packet. Default: true, on adtp-udp-quic false
max-pool-connections: 1               # Connections to open, at least 1. Default: 1
sockets: 1                            # Concurrent sockets per connection (1-8, udp and ftcp-*). Default: 1
hop-interval-sec: 0                   # Port-hopping interval in seconds (0 off, or 5-3600). Default: 0
# hop-ports: '8443,20000-20100'       # Optional destination port set (requires hop-interval-sec >= 5 or sockets > 1)
handshake-timeout-ms: 5000            # At least 100. Default: 5000
protocol-version: 2                   # Default: 2
