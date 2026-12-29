**`cipher`**: `string`

The encryption method of ADTP. Default value is `none`, which avoids encrypting twice when the upper layer is already encrypted. `adtp-udp-quic` and `adtp-ftcp-tls` do not accept `none`. Other available values: `auto`, `auto-fast`, `chacha20-poly1305`, `aes-128-gcm`, `chacha8-poly1305`, `chacha12-poly1305`, `chacha8-lite`.

**`mode`**: `string`

How lost packets are recovered. Available values: `fec` (forward error correction), `retransmit`. Default value is `fec`. The client decides, and the value of the server has no effect.

**`dial`**: `integer`

Trades more repair packets for less waiting, or the other way round. Default value is `0`. The valid range is `-100–100`. Values other than `0` require `fec` mode. The client decides, and the value of the server has no effect.

It sets the chance that the repairs sent at once are not enough. It applies to UDP datagrams and to the end of stream data, and does not change the rate of bulk transfers:

| `dial` | Chance to fall short |
| :---: | :---: |
| `-50` | 0.01% |
| `-25` | 0.1% |
| `0` | 1% |
| `25` | 10% |
| `43` and above | 50% |

A new connection does not know the loss of the path yet, so its first datagrams come with repairs. After that, a path without loss gets none with values above `-25`. Lower values always send them, so that even the first loss needs no waiting.

**`startup`**: `string`

The startup preset of the local sender. Available values: `conservative`, `normal`, `aggressive`, `insane`. Default value is `normal`.

The preset is not negotiated with the peer. The client setting controls upload and the server setting controls download. In both `fec` and `retransmit` modes, presets other than `normal` require `congestion.algo` to be `auto` or `bbr3`, and `ml-startup: false`.

| Preset | Initial `cwnd` | Initial `pacing` | Growth per 4B ACKed | Send warm cap |
| --- | :---: | :---: | :---: | :---: |
| `conservative` | `12 KiB` | `32 MiB/s` | `50%` | `128 KiB` |
| `normal` | `24 KiB` | `64 MiB/s` | `175%` | `512 KiB` |
| `aggressive` | `48 KiB` | `128 MiB/s` | `250%` | `2 MiB` |
| `insane` | `96 KiB` | `256 MiB/s` | `400%` | Transport cap |

The table applies to retransmit mode. In FEC mode the preset only sets how much is sent at once at the start: `16 KiB`, `64 KiB`, `128 KiB` and `256 KiB`. After that the sender follows the measured bandwidth.

**`startup-overrides`**: `object`

Overrides individual startup parameters of the local sender. Optional. There are **14** fields in total. Omitted fields keep the value of the `startup` preset, and unknown keys cause an error.

This option requires `auto`/`bbr3` and `ml-startup: false`. `warm-cap-kib` must not be smaller than the final initial cwnd.

- 2 fields for both FEC and Retransmit: `initial-cwnd-kib` (`6–1024`, in FEC mode what is sent at once at the start), `initial-pacing-mib-s` (`1–1024`).
- 12 fields for `mode: retransmit` only: `ack-growth-percent` (`1–800`), `warm-cap-kib` (`6–32768`), `probe-limit-percent` (`0–400`, `0` disables it), `retx-warm-percent` (`1–100`), `retx-warm-bdp-percent` (`1–200`), `retx-warm-cap-mb-s` (`1–1024`), `retx-pacing-gain-percent` (`100–800`), `retx-cwnd-gain-percent` (`100–800`), `retx-progress-percent` (`101–200`), `retx-stall-rounds` (`1–32`), `retx-flight-limit-percent` (`0–800`, `0` adds no cap), `retx-early-brake` (`bool`).

**`fec`**: `object`

The FEC settings. Optional. This option is only valid in `fec` mode. Fields:

- `policy`: `auto`, `fixed` or `off`. Default value is `auto`.
- `max-window`: the most packets one repair packet covers. The valid range is `1–64`. Default value is `64`. `fec-max-window` in `perf` also limits it.
- `fixed-redundancy-bps`: the redundancy with `policy: fixed`, in hundredths of a percent. The valid range is `0–10000`. Default value is `2000`, which is 20%.

**`congestion`**: `object`

The congestion control settings. Optional. This option only applies to `retransmit` mode. A client in `fec` mode must not set it. A server may always set it for the clients that use `retransmit`. Fields:

- `algo`: `auto`, `bbr3`, `copa`, `brutal-guarded` or `brutal`. Default value is `auto`.
- `warm-start`: whether to warm start from the local send history. Default value is `true`.
- `rx-warm-start`: whether to use the receive history of the reverse direction as a warm start hint. Default value is `true`.
- `ml-startup`: whether an ML model selects the startup tier dynamically. Default value is `false`. It is only valid with `auto`/`bbr3`, and it disables `startup-overrides`.
- `up-bps`: the rate at which this end sends with `brutal` and `brutal-guarded`, in bytes per second. The client value controls upload and the server value controls download. Default value is `13107200`, which is 100 Mbps in 1024-based units.
- `guard-delay-ms`: the valid range is `1–5000`. Default value is `45`.

**`max-rate-bps`**: `integer`

The ceiling of the local sending rate in bytes per second, including headers, retransmissions and repair packets. Optional. The default `0` means no ceiling. Other values are `16384–400000000`.

It works in both modes and is shared by all connections of the node. It only lowers the rate, and congestion control keeps working. The client value limits upload and the server value limits download. On a rate-limited line, a value slightly below the limit avoids queueing and loss.

**`mtu`**: `{ initial, max }`

The initial and maximum MTU. Default value is `{ initial: 1380, max: 1460 }`. `initial` is at least `1200`, and `max` at most `9000`.

**`max-streams`**: `integer`

The maximum number of concurrent streams per connection. Default value is `256`.

**`keepalive-interval-sec` / `idle-timeout-sec`**: `integer`

The keepalive interval and the idle timeout, in seconds. The defaults are `15` and `120`. The interval is `5–120`, and the timeout cannot be shorter than the interval.

**`path-cache-capacity` / `path-cache-ttl-secs`**: `integer`

The capacity and TTL of the path profile cache, which is keyed by peer IP. The TTL is in seconds. The defaults are `256` and `1800`. A capacity of `0` turns the cache off. FEC profiles expire after the TTL.

**`perf`**: `object`

Window and memory settings for this node only. Optional. Omitted keys follow the global [`perf`](/docs/config/perf/).

- `profile`: the preset. Available values: `low-memory`, `balanced`, `max-throughput`.
- `conn-window`: the connection window in bytes, at least `65536`. The presets use 1, 4 and 16 MiB.
- `stream-window`: the stream window in bytes, at least `16384` and no larger than `conn-window`. The presets use 256 KiB, 1 MiB and 4 MiB.
- `fec-max-window`: the largest FEC window, `1–64`. The presets use `16`, `32` and `64`.
- `replay-window-packets`: the anti-replay window in packets, at least `64`. The presets use `512`, `2048` and `4096`.
- `gf256-fec` and `checksum`: the SIMD choice. Available values: `auto`, `scalar`, `simd`.
