# psk: '<PSK>'                        # 32 字节，十六进制或 Base64．cipher 不为 none 时必填
# sni: www.example.com                # 伪装的服务器名，仅用于 adtp-udp-quic 且必填
# server-addr: '192.0.2.20:8443'      # 连接该地址，代替 server 和 port
# bind-addr: '192.0.2.10:0'           # 本地地址和端口．默认：由系统选择
enable-zero-rtt: true                 # 在首包中发送数据．默认：true，adtp-udp-quic 为 false
max-pool-connections: 1               # 打开的连接数，至少 1．默认：1
sockets: 1                            # 单连接并行套接字数（1-8，支持 udp 与 ftcp-*）．默认：1
hop-interval-sec: 0                   # 端口跳跃间隔秒数（0 关闭，或 5-3600）．默认：0
# hop-ports: '8443,20000-20100'       # 可选目的端口集合（需 hop-interval-sec >= 5 或 sockets > 1）
handshake-timeout-ms: 5000            # 至少 100．默认：5000
protocol-version: 2                   # 默认：2
