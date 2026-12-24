# happy-eyeballs:                           # 同时尝试域名的多个地址
#   enable: true                            # false 表示逐个尝试．默认：true
#   try-delay-ms: 250                       # 两次尝试的间隔毫秒数，10-5000．默认：250
#   # enable-prioritize-ipv6: true          # 优先 IPv6 或 IPv4．默认：跟随 dns.prefer
#   interleave: 1                           # 每个另一族地址之前的首选族地址数，1-8．默认：1
#   max-concurrent-try: 4                   # 同时尝试的数量，1-16．默认：4
