path: /xhttp
# host: xhttp.example.org
mode: auto                            # auto | packet-up | stream-up | stream-one
x-padding-bytes: '100-1000'
x-padding-obfs-mode: false            # true turns on the next four
x-padding-placement: query-in-header  # query-in-header | header | query | cookie
x-padding-key: x_padding
x-padding-header: X-Padding
x-padding-method: repeat-x            # repeat-x | tokenish
session-id-placement: path            # path | query | header | cookie
# session-id-key: X-Session
seq-placement: path                   # path | query | header | cookie
# seq-key: X-Seq
uplink-data-placement: auto           # auto | body | header | cookie
# uplink-data-key: X-Data
sc-max-each-post-bytes: 1000000
server-max-header-bytes: 8192
