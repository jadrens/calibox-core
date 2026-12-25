**`cipher`**: `string`

The encryption method of ADTP. Default value is `none`, which avoids encrypting twice when the upper layer is already encrypted. `adtp-udp-quic` does not accept `none`. Other available values: `auto`, `auto-fast`, `chacha20-poly1305`, `aes-128-gcm`, `chacha8-poly1305`, `chacha12-poly1305`, `chacha8-lite`.

**`obfs-password`**: `string`

The scrambling password of `adtp-udp-obfs`, `4–4096` bytes long and the same on both ends. Required for `adtp-udp-obfs` and not valid for other transports. Use a long random one. It only hides what the packets look like and does not replace `cipher`.

**`mode`**: `string`

How lost packets are recovered. Default value is `fec`. Available values:

- `fec`: forward error correction.
- `retransmit`: retransmission only.

**`dial`**: `integer`

The balance between residual loss and throughput. Default value is `0`. The valid range is `-100 to 100`. Values `< 0` lower residual loss, and values `> 0` favor throughput. A non-zero value is only valid in `fec` mode.

**`startup`**: `string`

The startup preset of the local sender. Available values: `conservative`, `normal`, `aggressive`, `insane`. Default value is `normal`.

The preset is not negotiated with the peer. The client setting controls upload and the server setting controls download. In both `fec` and `retransmit` modes, presets other than `normal` require `congestion.algo` to be `auto` or `bbr3`, and `ml-startup: false`.

| Preset | Initial `cwnd` | Initial `pacing` | Growth per 4B ACKed | Send warm cap |
| --- | :---: | :---: | :---: | :---: |
| `conservative` | `12 KiB` | `32 MiB/s` | `50%` | `128 KiB` |
| `normal` | `24 KiB` | `64 MiB/s` | `175%` | `512 KiB` |
| `aggressive` | `48 KiB` | `128 MiB/s` | `250%` | `2 MiB` |
| `insane` | `96 KiB` | `256 MiB/s` | `400%` | Transport cap |

**`startup-overrides`**: `object`

Overrides individual startup parameters of the local sender. Optional. There are **22** fields in total. Omitted fields keep the value of the `startup` preset, and unknown keys cause an error.

This option requires `auto`/`bbr3` and `ml-startup: false`. `warm-cap-kib` must not be smaller than the final initial cwnd.

- 5 fields for both FEC and Retransmit: `initial-cwnd-kib` (`6–1024`), `initial-pacing-mib-s` (`1–1024`), `ack-growth-percent` (`1–800`), `warm-cap-kib` (`6–32768`), `probe-limit-percent` (`0–400`, `0` disables it).
- 8 fields for `mode: fec` only: `fec-warm-percent` (`1–100`), `fec-reopen-percent` (`100–400`), `fec-slow-percent` (`1–100`), `fec-slow-delay-us` (`1–15000`), `fec-max-rounds` (`1–64`), `fec-validation-rounds` (`1–8`), `fec-validation-growth-percent` (`0–100`), `fec-validation-cap-percent` (`100–200`).
- 9 fields for `mode: retransmit` only: `retx-warm-percent` (`1–100`), `retx-warm-bdp-percent` (`1–200`), `retx-warm-cap-mb-s` (`1–1024`), `retx-pacing-gain-percent` (`100–800`), `retx-cwnd-gain-percent` (`100–800`), `retx-progress-percent` (`101–200`), `retx-stall-rounds` (`1–32`), `retx-flight-limit-percent` (`0–800`, `0` adds no cap), `retx-early-brake` (`bool`).

**`fec`**: `object`

The FEC settings. Optional. This option is only valid in `fec` mode. Fields:

- `policy`: `auto`, `fixed` or `off`. Default value is `auto`.
- `max-window`: the most packets one repair packet covers. The valid range is `1–64`. Default value is `64`. `fec-max-window` in `perf` also limits it.
- `fixed-redundancy-bps`: the redundancy with `policy: fixed`, in hundredths of a percent. The valid range is `0–10000`. Default value is `2000`, which is 20%.
- `recovery`: how redundancy is decided when `policy` is `auto`. Default value is `analytic`. Available values:
  - `analytic`: retransmission only while the sender is backlogged, and the `legacy` rule otherwise.
  - `legacy`: redundancy based on `dial` and the measured loss.
  - `delay-model`: retransmission only while backlogged, and a delay and overhead cost model otherwise.
  - `online`: `delay-model` with the redundancy price tuned at runtime.
  - `neural`: `delay-model` adjusted by a built-in neural network.
- `overhead-price-milli`: the price of redundancy in the cost model, in thousandths. Higher values send less redundancy. Default value is `250`. Used by `delay-model`, `online` and `neural`.
- `exogenous-delay-filter`: whether to exclude delay that does not respond to rate changes, such as Wi-Fi jitter, from the queue estimate. Default value is `true`.

**`congestion`**: `object`

The congestion control settings. Optional. This option is only valid in `retransmit` mode. Fields:

- `algo`: `auto`, `bbr3`, `copa`, `brutal-guarded` or `brutal`. Default value is `auto`.
- `warm-start`: whether to warm start from the local send history. Default value is `true`.
- `rx-warm-start`: whether to use the receive history of the reverse direction as a warm start hint. Default value is `true`.
- `ml-startup`: whether an ML model selects the startup tier dynamically. Default value is `false`. It is only valid with `auto`/`bbr3`, and it disables `startup-overrides`.
- `up-bps`, `down-bps`: the upload and download rates for `brutal` and `brutal-guarded`, in bytes per second. The defaults are `13107200` and `26214400`, which is 100 and 200 Mbps in 1024-based units.
- `guard-delay-ms`: the valid range is `1–5000`. Default value is `45`.

**`max-rate-bps`**: `integer`

The ceiling of the local sending rate in bytes per second, including headers, retransmissions and repair packets. Optional. The default `0` means no ceiling. Other values are `16384–400000000`.

It works in both modes and is shared by all connections of the node. It only lowers the rate, and congestion control keeps working. The client value limits upload and the server value limits download. On a rate-limited line, a value slightly below the limit avoids queueing and loss.

**`mtu`**: `{ initial, max }`

The initial and maximum MTU. Default value is `{ initial: 1380, max: 1460 }`. `initial` is at least `1200`, and `max` at most `9000`.

**`driver-type`**: `string`

The kernel driver that builds the Fake-TCP segments: `default` or `ebpf`. Defaults to `default`, which lets calibox choose and is `ebpf` today. Only for `adtp-ftcp-driver`.

**`driver-iface` / `ebpf-object`**: `string`

The interface to attach to and the eBPF object to load. Optional. These options are only valid for `adtp-ftcp-driver`. If not specified, the interface is detected from the routes and the object is `built-in`.

**`tun-name` / `tun-ip`**: `string`

The name of the dedicated TUN interface and its point-to-point CIDR. Optional. These options are only valid for `adtp-ftcp-tun`. If not specified, `100.127.x.1/30` is assigned automatically.

**`enable-tfo`**: `boolean`

Whether to send the handshake and the first data inside the `SYN`, which saves one round trip on a new connection. Only for `adtp-ftcp-*`, and needed on both ends. See [TCP Fast Open](/docs/protocols/adtp/#tcp-fast-open) for how it works and its limits. Default value is `false`.

**`max-streams`**: `integer`

The maximum number of concurrent streams per connection. Default value is `256`.

**`max-datagram-size`**: `integer`

The maximum datagram size. Default value is `1200`.

**`keepalive-interval-sec` / `idle-timeout-sec`**: `integer`

The keepalive interval and the idle timeout, in seconds. The defaults are `15` and `120`. The interval is `5–120`, and the timeout cannot be shorter than the interval.

**`path-cache-capacity` / `path-cache-ttl-secs`**: `integer`

The capacity and TTL of the path profile cache, which is keyed by peer IP. The TTL is in seconds. The defaults are `256` and `1800`. A capacity of `0` turns the cache off. FEC profiles expire after the TTL.

**`algo-switch-caps`**: `integer`

The capability bitmask for dynamic algorithm negotiation. Default value is `7`.

**`supported-versions`**: `list of integers`

The ADTP protocol versions accepted during negotiation. Default value is `[1]`.

**`perf`**: `object`

Window and memory settings for this node only. Optional. Omitted keys follow the global [`perf`](/docs/config/perf/).

- `profile`: the preset. Available values: `low-memory`, `balanced`, `max-throughput`.
- `conn-window`: the connection window in bytes, at least `65536`. The presets use 1, 4 and 16 MiB.
- `stream-window`: the stream window in bytes, at least `16384` and no larger than `conn-window`. The presets use 256 KiB, 1 MiB and 4 MiB.
- `fec-max-window`: the largest FEC window, `1–64`. The presets use `16`, `32` and `64`.
- `replay-window-packets`: the anti-replay window in packets, at least `64`. The presets use `512`, `2048` and `4096`.
- `slab-pool-bytes`: the memory pool in bytes. The presets use 512 KiB, 2 MiB and 8 MiB.
- `gf256-fec` and `checksum`: the SIMD choice. Available values: `auto`, `scalar`, `simd`.
