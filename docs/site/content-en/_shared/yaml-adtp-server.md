# psks: ['<PSK>']                     # 32 bytes in hex or Base64. Required unless cipher is none
# target: 'www.example.com:443'       # HTTP/3 website for strangers, only adtp-udp-quic. Default: no answer
allow-zero-rtt: true                  # Accept data in the first packet. Default: true
replay-window-ms: 30000               # Allowed clock difference, 1-300000. Default: 30000
replay-cache-capacity: 65536          # Remembered handshakes, at least 16. Default: 65536
# allow-udp-fallback: false           # Also accept adtp-udp, only adtp-ftcp-driver. Default: false
max-paths: 8                          # Max validated paths per client connection (1-8). Default: 8
