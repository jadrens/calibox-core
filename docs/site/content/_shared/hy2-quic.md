## `quic`

```yaml
quic:
  congestion: bbr
  bbr-profile: standard
  max-idle-timeout: 30
  keep-alive-period: 10
```

**`congestion`**: `string`

拥塞控制算法．可选值为 `bbr`、`cubic`、`reno`、`brutal` 和 `force-brutal`．默认为 `bbr`．

**`bbr-profile`**: `string`

BBR 档位．可选值为 `standard`、`aggressive` 和 `conservative`．默认为 `standard`．仅当拥塞控制算法为 `bbr` 时有效．

**`brutal`**: `object`

Brutal 参数．仅当拥塞控制算法为 `brutal` 或 `force-brutal` 时有效．

- `up` 和 `down`：上下行速率，如 `64 Mbps`，最小为 `0.5 Mbps`．至少填写一项，使用 `force-brutal` 时必须填写 `up`．
- `disable-loss-compensation`：是否关闭丢包补偿．默认为 `false`．

**`cwnd`**: `integer`

初始拥塞窗口的包数．可选，取值范围为 `4–20000`．不能与 `brutal` 或 `force-brutal` 同时使用．

**`udp-mtu`**: `integer`

UDP MTU．可选，取值范围为 `1200–1452`．启用 Salamander 时上限减少 8．

**`init-stream-receive-window` / `max-stream-receive-window` / `init-connection-receive-window` / `max-connection-receive-window`**: `integer`

流级与连接级接收窗口的字节数．可选．设为 `0` 时使用默认值：每个流 8 MiB，每个连接 20 MiB，启用 Chrome Parrot 时为 6 MiB 和 15 MiB．非零时必须 `>= 16384`．初始窗口不能大于最大窗口．

**`max-idle-timeout`**: `integer`

连接空闲超时，单位为秒．默认为 `30`，取值范围为 `4–120`．客户端启用 Chrome Parrot 时固定为 `30`．

**`keep-alive-period`**: `integer`

心跳间隔，单位为秒．默认为 `0`，表示不发送．其他取值范围为 `2–60`．

**`max-incoming-streams`**: `integer`

对端可以同时打开的双向流上限．默认为 `100`，必须 `>= 8`．

**`disable-path-mtu-discovery` / `disable-gso`**: `boolean`

是否关闭路径 MTU 发现和 GSO．两项默认均为 `false`．
