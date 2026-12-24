# vision-seed:                          # Vision 填充．默认：与 Xray 相同
#   packets: 1                          # 内层不是 TLS 时填充的包数，1-64．没有 scheme 时必填
#   regular-min: 0                      # 非 TLS 数据的填充字节数，0-2048．默认：0
#   regular-max: 256                    # 默认：256
#   # long-min: 0                       # TLS 数据的填充字节数，0-2048．默认：补足到 900-1400 字节
#   # long-max: 512                     # 默认：设置 long-min 时为 512
#   delay-min-ms: 0                     # 每个包之前的随机延迟，0-100．默认：0
#   delay-max-ms: 0                     # 默认：0
#   interval-ms: 0                      # 包之间的固定延迟，0-100．默认：0
#   # scheme: ['0=128-256', 'stop=2']   # 指定单个包的长度．默认：无
