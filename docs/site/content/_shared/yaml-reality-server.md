server-names: [cover.example.org]       # target 的 SNI，只有一个时可用 server-name．必填
target: 'cover.example.org:443'         # 其他访问者看到的网站．与 ext.http-target 二选一
private-key: '<X25519 private key>'     # 必填
short-ids: ['<short id>']               # 只有一个时可用 short-id．默认：一个空标识
flow: xtls-rprx-vision                  # Vision，唯一可用的值．默认：不使用 Vision
# mldsa65-seed: '<ML-DSA-65 seed>'      # 后量子签名．默认：无
# max-time-diff: 60000                  # 允许的时钟偏差毫秒数，0 表示不限制．默认：60000
# ver-limit:                            # 允许的客户端版本．默认：全部
#   enable: true                        # 默认：true
#   min: '1.8.0'                        # 默认：不限制
#   max: '26.3.27'                      # 默认：不限制
# xver: 0                               # 发往 target 或 http-target 网站的 PROXY protocol：0 | 1 | 2．默认：0
# fallbacks:                            # 匹配的连接使用其他目标．默认：[]
#   - dest: '127.0.0.1:8443'            # 写法同 target．必填
#     name: cover.example.org           # SNI．默认：不限
#     alpn: h2                          # 默认：不限
#     path: /                           # HTTP 路径的开头．默认：不限
#     xver: 0                           # 0 | 1 | 2．默认：0
#     rxcap:                            # 来自访问者方向的限速．默认：无
#       after: 64 KiB                   # 此前不限速．默认：0
#       rate: 1 MiB/s                   # 默认：不限速
#       burst-rate: 2 MiB/s             # 默认：同 rate
#     txcap: { rate: 16 Mbps }          # 发往访问者方向的限速．默认：无
# tfo: false                            # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
# tcp-congestion:                       # 默认：使用 DirTLS 时为以下值，否则为系统设置
#   <!-- quote: yaml-tcp-congestion -->
# ext:                                  # 其他实现不支持的参数．默认：无
#   dirtls:
#     enable: false                     # 启用 DirTLS．默认：false
#     secret: '<DirTLS secret>'         # 与客户端相同．启用 DirTLS 时必填
#   <!-- quote: yaml-vision-seed -->
#   http-target:                        # 代替 target：用自己的证书接待其他访问者，反代 HTTP 网站．默认：无
#     dest: '127.0.0.1:8080'            # HTTP 网站，写法同 target．必填
#     cert-file: /etc/ssl/cover.crt     # 证书链 PEM．也可用 cert 写内联 PEM 行．必填
#     key-file: /etc/ssl/cover.key      # 私钥 PEM．也可用 key 写内联 PEM 行．必填
#     host: www.example.org             # 改写请求的 Host．默认：访问者的 Host
#     alpn: [h2, http/1.1]              # 只能是 h2 和 http/1.1．默认：[h2, http/1.1]
