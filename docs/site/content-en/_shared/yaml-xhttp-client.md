# headers: { X-Custom: value }                # Extra request headers. Default: none
uplink-http-method: POST                      # GET only with mode: packet-up. Default: POST
# session-id-table: Base62                    # Set together with session-id-length. Default: a random UUID
# session-id-length: '16-32'                  # Number or range
# uplink-chunk-size: '3000-4000'              # At least 64. Default: 3000-4000 in a header, 2048-3072 in a cookie
sc-min-posts-interval-ms: 30                  # Wait between two uploads. Default: 30
no-grpc-header: false                         # Leave out Content-Type: application/grpc. Default: false
xmux:                                         # Connection reuse. The first five accept a range, 0 is no limit
  max-connections: 3                          # Connections to open. Default: 3
  # max-concurrency: 16                       # Streams per connection, instead of max-connections. Default: 0
  c-max-reuse-times: 0                        # Uses of one connection. Default: 0
  h-max-request-times: '600-900'              # Requests on one connection. Default: 600-900
  h-max-reusable-secs: '1800-3000'            # Seconds a connection is reused. Default: 1800-3000
  h-keep-alive-period: 0                      # Seconds between PINGs, 0 is like Chrome, -1 is off. Default: 0
# download-settings:                          # Send downloads through another address. Default: none
#   server: download.example.org              # Required
#   port: 443                                 # Required
#   config:                                   # Same fields as this config
#     path: /xhttp                            # Default: /
