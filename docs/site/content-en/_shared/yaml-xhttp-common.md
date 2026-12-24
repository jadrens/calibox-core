path: /xhttp                                  # Same on both ends. Default: /
# host: xhttp.example.org                     # Host header. Default: any on the server, server-name on the client
mode: auto                                    # auto | packet-up | stream-up | stream-one. Default: auto
x-padding-bytes: '100-1000'                   # Number or range. Default: 100-1000
x-padding-obfs-mode: false                    # true turns on the next four. Default: false
x-padding-placement: query-in-header          # query-in-header | header | query | cookie. Default: query-in-header
x-padding-key: x_padding                      # Query or cookie name. Default: x_padding
x-padding-header: X-Padding                   # Header name. Default: X-Padding
x-padding-method: repeat-x                    # repeat-x | tokenish. Default: repeat-x
session-id-placement: path                    # path | query | header | cookie. Default: path
# session-id-key: X-Session                   # Not with path. Default: X-Session or x_session
seq-placement: path                           # path | query | header | cookie. Default: path
# seq-key: X-Seq                              # Not with path. Default: X-Seq or x_seq
uplink-data-placement: auto                   # auto | body | header | cookie. Default: auto
# uplink-data-key: X-Data                     # For header and cookie. Default: X-Data or x_data
sc-max-each-post-bytes: 1000000               # Largest upload request. Default: 1000000
server-max-header-bytes: 8192                 # Largest request header. Default: 8192
