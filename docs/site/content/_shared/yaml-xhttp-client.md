# headers: { X-Custom: value }                # 附加的请求头．默认：无
uplink-http-method: POST                      # GET 仅用于 mode: packet-up．默认：POST
# session-id-table: Base62                    # 与 session-id-length 同时填写．默认：随机 UUID
# session-id-length: '16-32'                  # 整数或范围
# uplink-chunk-size: '3000-4000'              # 至少 64．默认：header 为 3000-4000，cookie 为 2048-3072
sc-min-posts-interval-ms: 30                  # 两次上传的间隔毫秒数．默认：30
no-grpc-header: false                         # 不发送 Content-Type: application/grpc．默认：false
xmux:                                         # 连接复用．前五项可以填写范围，0 表示不限制
  max-connections: 3                          # 打开的连接数．默认：3
  # max-concurrency: 16                       # 每个连接的流数，代替 max-connections．默认：0
  c-max-reuse-times: 0                        # 每个连接的复用次数．默认：0
  h-max-request-times: '600-900'              # 每个连接的请求数．默认：600-900
  h-max-reusable-secs: '1800-3000'            # 连接可复用的秒数．默认：1800-3000
  h-keep-alive-period: 0                      # PING 的间隔秒数，0 与 Chrome 相同，-1 为关闭．默认：0
# download-settings:                          # 下载走另一个地址．默认：无
#   server: download.example.org              # 必填
#   port: 443                                 # 必填
#   config:                                   # 与本 config 的字段相同
#     path: /xhttp                            # 默认：/
