## `transport.config.vision-seed`

```yaml
vision-seed:
  packets: 2
  regular-min: 8
  regular-max: 16
  long-min: 16
  long-max: 32
  delay-min-ms: 0
  delay-max-ms: 1
  interval-ms: 1
  scheme: ['0=128-256', '1=256', 'stop=2']
```

设置 Vision 握手阶段的填充长度与发送时序．省略时与 Xray 的填充方式相同．

**`packets`**: `integer`

内层不是 TLS 时填充的包数，取值范围为 `1–64`．没有设置 `scheme` 时必填．

**`regular-min` / `regular-max`**: `integer`

非 TLS 数据随机填充的字节范围，上限为 `2048`．默认分别为 `0` 和 `256`．

**`long-min` / `long-max`**: `integer`

TLS 数据随机填充的字节范围，上限为 `2048`．两项都省略时，短包补足到 `900–1400` 字节．只设置 `long-min` 时，`long-max` 为 `512`．

**`delay-min-ms` / `delay-max-ms`**: `integer`

每个包之前的随机延迟范围，单位为毫秒．默认均为 `0`，上限为 `100`．

**`interval-ms`**: `integer`

包之间的固定延迟，单位为毫秒．默认为 `0`，上限为 `100`．

**`scheme`**: `字符串列表`

按包序号指定帧长度．格式为 `'<索引>=<长度>'` 或 `'<索引>=<最小>-<最大>'`．`'stop=<N>'` 指定填充多少个包后停止，取值范围为 `1–64`．索引的取值范围为 `0–63`．长度包含帧头，索引 `0` 必须大于 `21`，其他索引必须大于 `5`，上限为 `8192`．
