# psks: ['<PSK>']                     # 32 字节，十六进制或 Base64．cipher 不为 none 时必填
# target: 'www.example.com:443'       # 向陌生人展示的 HTTP/3 网站，仅用于 adtp-udp-quic．默认：不回应
allow-zero-rtt: true                  # 接受首包中的数据．默认：true
replay-window-ms: 30000               # 允许的时钟偏差，1-300000．默认：30000
replay-cache-capacity: 65536          # 记住的握手数，至少 16．默认：65536
# allow-udp-fallback: false           # 同时接受 adtp-udp，仅用于 adtp-ftcp-driver．默认：false
max-paths: 8                          # 单连接最多允许的已验证路径数（1-8）．默认：8
