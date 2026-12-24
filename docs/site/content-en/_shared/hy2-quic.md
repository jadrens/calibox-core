## `quic`

```yaml
quic:
  congestion: bbr
  bbr-profile: standard
  max-idle-timeout: 30
  keep-alive-period: 10
```

**`congestion`**: `string`

The congestion control algorithm. Available values: `bbr`, `cubic`, `reno`, `brutal`, `force-brutal`. Default value is `bbr`.

**`bbr-profile`**: `string`

The BBR profile. This option is only valid when `congestion` is set to `bbr`. Available values: `standard`, `aggressive`, `conservative`. Default value is `standard`.

**`brutal`**: `object`

The Brutal settings. This option is only valid when `congestion` is set to `brutal` or `force-brutal`. Fields:

- `up`, `down`: the rates, such as `64 Mbps`. At least one is required, and `force-brutal` requires `up`. The minimum is `0.5 Mbps`.
- `disable-loss-compensation`: whether to stop sending faster to make up for loss. Default value is `false`.

**`cwnd`**: `integer`

The initial congestion window, in packets. Optional. The valid range is `4–20000`. Cannot be used with `brutal` or `force-brutal`.

**`udp-mtu`**: `integer`

The UDP MTU. Optional. The valid range is `1200–1452`. With Salamander, the upper bound is 8 lower.

**`init-stream-receive-window` / `max-stream-receive-window` / `init-connection-receive-window` / `max-connection-receive-window`**: `integer`

The initial and maximum receive windows of streams and connections, in bytes. Optional. `0` uses the default: 8 MiB per stream and 20 MiB per connection, or 6 MiB and 15 MiB with Chrome Parrot. Any other value must be `>= 16384`. The initial window cannot be larger than the maximum.

**`max-idle-timeout`**: `integer`

The idle timeout of the connection, in seconds. Default value is `30`. The valid range is `4–120`. A client with Chrome Parrot always uses `30`.

**`keep-alive-period`**: `integer`

The keep-alive interval, in seconds. Default value is `0`, which sends none. Any other value must be in the range `2–60`.

**`max-incoming-streams`**: `integer`

The maximum number of concurrent bidirectional streams the peer can open. Default value is `100`. Must be `>= 8`.

**`disable-path-mtu-discovery` / `disable-gso`**: `boolean`

Whether to disable path MTU discovery or GSO. Default value is `false` for both.
