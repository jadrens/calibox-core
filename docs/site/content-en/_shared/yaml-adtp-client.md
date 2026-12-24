# psk: '<PSK>'                        # 32 bytes in hex or Base64. Required unless cipher is none
# server-addr: '192.0.2.20:8443'      # Connect to this address instead of server and port
# bind-addr: '192.0.2.10:0'           # Local address and port. Default: chosen by the OS
enable-zero-rtt: true                 # Send data in the first packet. Default: true
max-pool-connections: 1               # Connections to open, at least 1. Default: 1
handshake-timeout-ms: 5000            # At least 100. Default: 5000
protocol-version: 2                   # Default: 2
