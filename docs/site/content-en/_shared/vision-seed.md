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

Sets the padding length and timing of the Vision handshake phase.

**`packets`**: `integer`

The number of packets in the padding phase. The maximum is `64`.

**`regular-min` / `regular-max`**: `integer`

The range of random padding for regular packets. The maximum is `2048`. `regular-max` defaults to `256`.

**`long-min` / `long-max`**: `integer`

The range of random padding for long packets. The maximum is `2048`. `long-max` defaults to `512`.

**`delay-min-ms` / `delay-max-ms`**: `integer`

The range of the random delay, in milliseconds. The maximum is `100`.

**`interval-ms`**: `integer`

The interval between fragments, in milliseconds. The maximum is `100`.

**`scheme`**: `list of strings`

The frame sizes of each packet, written as `'<index>=<len>'` or `'<index>=<min>-<max>'`. `'stop=<N>'` sets the number of packets after which padding stops.
