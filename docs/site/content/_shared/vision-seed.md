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

设置 Vision 握手阶段的填充长度与发送时序．

**`packets`**: `integer`

填充阶段处理的包数，上限为 `64`．

**`regular-min` / `regular-max`**: `integer`

常规包随机填充的字节范围，上限为 `2048`．`regular-max` 默认为 `256`．

**`long-min` / `long-max`**: `integer`

长包随机填充的字节范围，上限为 `2048`．`long-max` 默认为 `512`．

**`delay-min-ms` / `delay-max-ms`**: `integer`

随机延迟的范围，上限为 `100` ms．

**`interval-ms`**: `integer`

分片的发送间隔，上限为 `100` ms．

**`scheme`**: `字符串列表`

按包序号指定帧长度．格式为 `'<索引>=<长度>'` 或 `'<索引>=<最小>-<最大>'`．`'stop=<N>'` 指定在第几个包停止．
