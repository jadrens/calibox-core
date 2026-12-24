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

Sets the padding length and timing of the Vision handshake phase. Without this object, the padding is the same as in Xray.

**`packets`**: `integer`

The number of packets that are padded when the inner traffic is not TLS. The valid range is `1–64`. Required unless `scheme` is set.

**`regular-min` / `regular-max`**: `integer`

The range of random padding for data that is not TLS, in bytes. The maximum is `2048`. The defaults are `0` and `256`.

**`long-min` / `long-max`**: `integer`

The range of random padding for TLS data, in bytes. The maximum is `2048`. If both are omitted, short packets are filled up to `900–1400` bytes. If only `long-min` is set, `long-max` is `512`.

**`delay-min-ms` / `delay-max-ms`**: `integer`

The range of the random delay before each packet, in milliseconds. Default value is `0` for both. The maximum is `100`.

**`interval-ms`**: `integer`

The fixed delay between packets, in milliseconds. Default value is `0`. The maximum is `100`.

**`scheme`**: `list of strings`

The frame sizes of each packet, written as `'<index>=<len>'` or `'<index>=<min>-<max>'`. `'stop=<N>'` sets the number of packets after which padding stops. The index is `0–63`. The size includes the header, so it must be above `21` for index `0` and above `5` for the others, up to `8192`. `<N>` is `1–64`.
