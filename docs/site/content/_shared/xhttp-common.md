**`x-padding-bytes`**: `integer` | `string`

随机填充的长度，写成整数或 `'100-1000'` 形式的范围．默认为 `100-1000`．不能关闭．

**`x-padding-obfs-mode`**: `boolean`

是否自定义填充的位置和形式．默认为 `false`，此时填充放在 `Referer` 头中，以下四个 `x-padding-*` 字段不生效．

**`x-padding-placement`**: `string`

填充的位置．可选值为 `query-in-header`、`header`、`query` 和 `cookie`．默认为 `query-in-header`．

**`x-padding-key`**: `string`

填充的参数名或 Cookie 名．默认为 `x_padding`．

**`x-padding-header`**: `string`

填充所在的 HTTP 头．默认为 `X-Padding`．

**`x-padding-method`**: `string`

填充内容的生成方式．可选值为 `repeat-x` 和 `tokenish`．默认为 `repeat-x`．

**`session-id-placement` / `seq-placement`**: `string`

会话 ID 与上传包序号的位置，两端一致．可选值为 `path`、`query`、`header` 和 `cookie`．默认为 `path`．

**`session-id-key` / `seq-key`**: `string`

会话 ID 与序号的名称，两端一致．放在 `header` 时默认为 `X-Session` 和 `X-Seq`，放在 `query` 或 `cookie` 时默认为 `x_session` 和 `x_seq`．放在 `path` 时不使用．

**`uplink-data-placement`**: `string`

`packet-up` 上传数据的位置．可选值为 `auto`、`body`、`header` 和 `cookie`．默认为 `auto`．`header` 和 `cookie` 要求 `mode: packet-up`．

**`uplink-data-key`**: `string`

上传数据放在 `header` 或 `cookie` 时的名称．分别默认为 `X-Data` 和 `x_data`．

**`sc-max-each-post-bytes`**: `integer` | `string`

`packet-up` 每个请求携带的最大字节数．整数或 `'最小-最大'` 形式的范围．默认为 `1000000`．服务端拒绝超过该值的请求．

**`server-max-header-bytes`**: `integer`

请求头的大小上限，单位为字节．默认为 `8192`．数据放在 `header` 或 `cookie` 时，客户端按它计算每个请求能携带多少数据．
