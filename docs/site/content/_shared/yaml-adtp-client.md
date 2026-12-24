# psk: '<PSK>'                        # 32 字节，十六进制或 Base64．cipher 不为 none 时必填
# server-addr: '192.0.2.20:8443'      # 连接该地址，代替 server 和 port
# bind-addr: '192.0.2.10:0'           # 本地地址和端口．默认：由系统选择
enable-zero-rtt: true                 # 在首包中发送数据．默认：true
max-pool-connections: 1               # 打开的连接数，至少 1．默认：1
handshake-timeout-ms: 5000            # 至少 100．默认：5000
protocol-version: 2                   # 默认：2
