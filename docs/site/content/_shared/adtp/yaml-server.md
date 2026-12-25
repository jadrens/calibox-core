allow-zero-rtt: true                  # 接受首包中的数据．默认：true
replay-window-ms: 30000               # 允许的时钟偏差，1-300000．默认：30000
replay-cache-capacity: 65536          # 记住的握手数，至少 16．默认：65536
max-paths: 8                          # 单连接最多允许的已验证路径数（1-8）．默认：8
