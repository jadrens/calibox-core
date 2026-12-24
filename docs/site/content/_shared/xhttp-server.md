**`no-sse-header`**: `boolean`

是否不发送 `Content-Type: text/event-stream` 响应头．默认为 `false`．

**`sc-max-buffered-posts`**: `integer`

每个会话最多缓存多少个乱序到达的上传请求．默认为 `30`．

**`sc-stream-up-server-secs`**: `integer` | `string`

`stream-up` 方式下，服务端每隔多少秒发送一次填充以保持连接．整数或 `'最小-最大'` 形式的范围．默认为 `20-80`．

**`h2-params`**: `object`

HTTP/2 服务端参数．可选．

- `max-concurrent-streams`：单个连接的并发流上限．默认为 `200`．
- `max-read-frame-size`：接收的最大帧，单位为字节．默认为 `16384`，取值范围为 `16384–16777215`．
- `max-receive-buffer-per-connection` 和 `max-receive-buffer-per-stream`：连接级与流级接收窗口，单位为字节．默认均为 `1048576`．
- `send-ping-timeout`：每隔多少秒发送一次 PING．默认为 `0`，表示不发送．
- `ping-timeout`：多少秒未收到 PING 响应时断开连接．默认为 `20`．
- `max-decoder-header-table-size`、`max-encoder-header-table-size`、`write-byte-timeout` 和 `permit-prohibited-cipher-suites`：仅为兼容 Xray 配置而接受，不生效．
