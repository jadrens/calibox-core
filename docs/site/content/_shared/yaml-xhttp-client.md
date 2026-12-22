# headers: { X-Custom: value }
uplink-http-method: POST
# session-id-table: Base62  # 与 session-id-length 成对填写
# session-id-length: '16-32'
# uplink-chunk-size: '3000-4000'
sc-min-posts-interval-ms: 30
no-grpc-header: false
xmux:
  max-connections: 3        # 或 max-concurrency
  c-max-reuse-times: 0
  h-max-request-times: '600-900'
  h-max-reusable-secs: '1800-3000'
  h-keep-alive-period: 0
# download-settings:        # 下载走另一个地址
#   server: download.example.org
#   port: 443
#   config:
#     path: /xhttp
