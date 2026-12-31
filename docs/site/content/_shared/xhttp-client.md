**`headers`**: `object`

附加的请求头．可选．不能包含 `host`，请使用 `host` 字段．

`User-Agent` 决定模仿哪种浏览器，可以填写 `chrome`、`firefox`、`safari`、`edge`、`curl` 或 `golang`，也可以填写完整的内容．默认为 `chrome`．前四种会补上该浏览器发送的其他请求头．

使用 HTTP/2 时，连接设置、窗口大小、请求优先级和请求头的顺序也与该浏览器一致．`edge`、`curl`、`golang` 和无法识别的内容按 Chrome 处理．TLS 握手不模仿浏览器．

**`uplink-http-method`**: `string`

上传使用的 HTTP 方法．默认为 `POST`．`GET` 要求 `mode: packet-up`．

**`session-id-table`**: `string`

生成会话 ID 使用的字符．可选，省略时使用随机 UUID．可以填写字符本身（只能使用 URL 安全的字符），或预设名 `ALPHABET`、`Alphabet`、`alphabet`、`BASE36`、`base36`、`Base62`、`HEX`、`hex` 和 `number`．

**`session-id-length`**: `integer` | `string`

会话 ID 的长度．设置 `session-id-table` 时必填．整数或 `'最小-最大'` 形式的范围．组合数太少时会报错．

**`uplink-chunk-size`**: `integer` | `string`

数据放在 `header` 或 `cookie` 时每段的长度，至少为 `64`．整数或 `'最小-最大'` 形式的范围．`header` 默认为 `3000-4000`，`cookie` 默认为 `2048-3072`．

**`sc-min-posts-interval-ms`**: `integer` | `string`

两次 `packet-up` 上传之间的最短间隔，单位为毫秒．整数或 `'最小-最大'` 形式的范围．默认为 `30`．

**`no-grpc-header`**: `boolean`

流式上传时是否不发送 `Content-Type: application/grpc`．默认为 `false`．

**`xmux`**: `object`

连接复用．可选．省略时使用 `max-connections: 3`、`h-max-request-times: 600-900` 和 `h-max-reusable-secs: 1800-3000`．只要填写了任意一项，其余各项就默认为不限制．除最后一项外，各字段填写整数或 `'最小-最大'` 形式的范围，`0` 表示不限制．

- `max-concurrency`：每个连接同时承载的代理连接数．不能与 `max-connections` 同时使用．
- `max-connections`：最多打开多少个连接．
- `c-max-reuse-times`：每个连接最多复用多少次．
- `h-max-request-times`：每个连接最多发送多少个 HTTP 请求．
- `h-max-reusable-secs`：连接使用多少秒后不再复用．
- `h-keep-alive-period`：HTTP/2 PING 的间隔，单位为秒．`0` 表示与 Chrome 相同：空闲时不发送，超过 `10` 秒没有收到数据后再次使用连接时才发送一次．负数表示关闭．

**`download-settings`**: `{ server, port, config }`

让下载走另一个地址．可选．`server` 和 `port` 必填．`config` 接受 `type: xhttp` 的字段，不能再嵌套 `download-settings`．
