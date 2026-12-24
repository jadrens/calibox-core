path: /xhttp                                  # 两端一致．默认：/
# host: xhttp.example.org                     # Host 头．默认：服务端不限，客户端用 server-name
mode: auto                                    # auto | packet-up | stream-up | stream-one．默认：auto
x-padding-bytes: '100-1000'                   # 整数或范围．默认：100-1000
x-padding-obfs-mode: false                    # true 时以下四项生效．默认：false
x-padding-placement: query-in-header          # query-in-header | header | query | cookie．默认：query-in-header
x-padding-key: x_padding                      # 查询参数或 Cookie 名．默认：x_padding
x-padding-header: X-Padding                   # 头的名称．默认：X-Padding
x-padding-method: repeat-x                    # repeat-x | tokenish．默认：repeat-x
session-id-placement: path                    # path | query | header | cookie．默认：path
# session-id-key: X-Session                   # 不用于 path．默认：X-Session 或 x_session
seq-placement: path                           # path | query | header | cookie．默认：path
# seq-key: X-Seq                              # 不用于 path．默认：X-Seq 或 x_seq
uplink-data-placement: auto                   # auto | body | header | cookie．默认：auto
# uplink-data-key: X-Data                     # 用于 header 和 cookie．默认：X-Data 或 x_data
sc-max-each-post-bytes: 1000000               # 单个上传请求的上限．默认：1000000
server-max-header-bytes: 8192                 # 请求头的上限．默认：8192
