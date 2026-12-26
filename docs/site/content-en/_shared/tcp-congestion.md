```yaml typical
tcp-congestion:
  algorithm: bbr
  bbr-profile: standard   # aggressive sends faster
```

```yaml full
tcp-congestion:
  <!-- quote: yaml-tcp-congestion -->
```

With a fixed rate:

```yaml
tcp-congestion:
  algorithm: brutal
  prefer: ebpf
  brutal-rate: 100 Mbps
  brutal-cwnd-gain: 2.0
```

Applies to the current TCP socket and never changes the global `sysctl`.

Congestion control only affects data that the local host sends. Each leg is configured on its sender:

| Direction | Where to configure |
| --- | --- |
| Client → proxy server | VLESS or Shadowsocks outbound on the client |
| Proxy server → client | VLESS or Shadowsocks inbound on the server |
| Relay → next hop | VLESS or Shadowsocks outbound on the relay |
| Proxy server → target website | [Direct outbound](/docs/config/outbounds/direct/#tcp-congestion) on the server |

The target website → proxy server direction is decided by the website and cannot be controlled locally.

The eBPF module is built into calibox. If a node in the configuration uses it, calibox loads it at startup or reload. It stays loaded after calibox exits, so a restart on the same network keeps the learned bandwidth. A newer calibox replaces it, and open connections keep the version they started with.

Loading needs root and Linux 5.15 or later (6.0 or later on arm64). Under systemd with a restricted `CapabilityBoundingSet`, it needs `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN`. If it cannot be loaded, connections use the fallback described under `prefer`, and [`GET /warnings`](/docs/other/webapi/system/#get-warnings) gives the reason. A module loaded by hand with `tools/kernel/ebpf/tcp-cc/load.sh` is left as it is. See `tools/kernel/ebpf/tcp-cc/README.md` for unloading and runtime tuning.

All four BBR profiles share the same loss recovery logic in Linux eBPF and Android `tcp_cbcc.ko`. When losses persist, smoothed RTT stays near its minimum and there is no active ECN feedback, the sender pauses repeated cuts to the window limit and briefly raises its pacing rate during bandwidth probes. Rising queue delay or congestion marks restore normal backoff.

When a connection has negotiated ECN, `cb_bbr*` responds to congestion marks. Linux does not request ECN on outgoing connections by default. Set `net.ipv4.tcp_ecn=1` to enable it.

On Android, only algorithms already registered in the kernel are selected. GKI kernels usually ship without BBR, so it has to be loaded as a kernel module with root. For arm64 kernels before 6.0, `tools/kernel/module/tcp-cc` provides `cb_bbr*` and `cb_brutal` with every option on this page. The module can be built into calibox, see `tools/kernel/module/tcp-cc/README.md`. It is then loaded automatically when a node uses it, calibox has root and the kernel version is exactly the same. If the phone restarts unexpectedly after that, it is no longer loaded automatically. Until it is loaded the OS default is kept. New connections use it once it is loaded, without restarting calibox.

On Windows, the driver `tcp-cc-win.sys` provides `cb_bbr*` and `cb_brutal`. It supports every field on this page, and `prefer` has no effect. It is only used if needed:

- Put `tcp-cc-win.sys` in the directory of `calibox-core.exe` and run calibox as administrator. The driver loads by itself and stops when calibox exits, so the learned bandwidth is lost by the next start. Without it, [`config.on-unprivileged.tcp-cc`](/docs/config/config/#config-on-unprivileged) applies.
- It works for outbounds, not for inbounds. It handles up to 128 connections at once, and the others use the default of the system. So do connections that have been idle for 2 minutes.
- The driver handles each packet itself. That pays off on lines that lose packets, and costs speed on very fast networks. In a virtual machine, uploads went from about 30 to 130–190 Mbit/s with 20 ms of delay and 1% loss, and from about 1600 to 250–430 Mbit/s on a local network without loss.
- It is not signed by Microsoft and only loads in test mode, so it is not part of the packages. Its [hash is checked](/docs/protocols/adtp/#windows-driver) too. See `tools/kernel/windows/README.md` for how to build it.

**`algorithm`**: `string`

The congestion control algorithm. Available values:

- `bbr`: the default.
- `brutal`: sends at a fixed rate.
- `system`: does not override the OS setting. Only `prefer` can be set with it.

**`prefer`**: `string`

Which implementation is tried first. Available values: `ebpf`, `kernel`. Default value is `ebpf`. The other implementation is used as the fallback. If neither is available, the OS default is kept.

The table lists the names in the order they are tried:

| `algorithm` | `prefer: ebpf` | `prefer: kernel` |
| --- | :---: | :---: |
| `bbr` | `cb_bbr*`, then `bbr` | `bbr`, then `cb_bbr*` |
| `brutal` | `cb_brutal`, then `brutal` | `brutal`, then `cb_brutal` |

**`bbr-profile`**: `string`

The BBR profile. This option is only valid with `algorithm: bbr`. Available values: `conservative`, `standard`, `aggressive`, `insane`. Default value is `standard`. The kernel `bbr` ignores it.

| Profile | TCP name | Startup pacing / cwnd | Stall rounds | Send warm cap (pkts) | RX-only warm cap (pkts) | Warm pacing / BDP | Max warm rounds |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `conservative` | `cb_bbr_cons` | `2.25 / 2` | `2` | `96` | `16` | `75% / 75%` | `3` |
| `standard` | `cb_bbr` | `2.77 / 2` | `3` | `384` | `32` | `100% / 100%` | `4` |
| `aggressive` | `cb_bbr_aggr` | `3.5 / 2.5` | `4` | `1536` | `64` | `100% / 100%` | `6` |
| `insane` | `cb_bbr_insane` | `5 / 3` | `5` | No profile cap | `96` | `125% / 125%` | `8` |

**`warm-start`**: `boolean`

Whether to start from the peak rate learned from earlier connections. Default value is `true`. This option is only valid with `algorithm: bbr` on eBPF. Learned peaks are kept for each node name, network and peer IP.

**`ecn`**: `string`

How eBPF BBR responds to ECN congestion marks. This option is only valid with `algorithm: bbr`. Available values: `auto`, `off`. Default value is `auto`, which responds as the selected profile defines. `off` ignores the marks and cannot be combined with `ecn-*` keys in `bbr-overrides`.

This option does not control ECN negotiation. To disable ECN, set `net.ipv4.tcp_ecn=0`. With only `ecn: off`, routers still mark packets instead of dropping them, and queues can build up.

| Profile | `ecn-classic-cut-pct` | `ecn-factor-pct` | `ecn-thresh-pct` |
| --- | :---: | :---: | :---: |
| `conservative` | `20` | `40` | `40` |
| `standard` | `15` | `33` | `50` |
| `aggressive` | `10` | `25` | `60` |
| `insane` | `7` | `20` | `75` |

**`brutal-rate`**: `string` | `integer`

The target sending rate. Required for `algorithm: brutal`. The valid range is `500 Kbps to 1 Tbps`. A plain integer is bytes per second.

**`brutal-cwnd-gain`**: `number`

The window gain for `algorithm: brutal`. Optional. Default value is `2.0`. The valid range is `0.5–8.0`.

**`bbr-overrides`**: `object`

Overrides individual BBR parameters for each socket. Optional. This option is only valid with `algorithm: bbr` on eBPF. Omitted keys keep the value of the selected `bbr-profile`. An explicit `0` is applied as is. Unknown or duplicate keys cause an error.

The values are captured per socket. They do not change the shared profile table, and later `ctl.py set` calls do not affect them. Gain multipliers are limited to `16` and rounded to `1/256`. After rounding they must be `> 0`, except for `extra-acked-gain`.

| Group | Keys | Bounds / Notes |
| --- | --- | --- |
| Gains (8) | `startup-pacing-gain`, `startup-cwnd-gain`, `drain-gain`, `cwnd-gain`, `probe-up-gain`, `probe-down-gain`, `full-bw-thresh` | `0 < gain <= 16` (must be `> 0` after rounding) |
| Gain | `extra-acked-gain` | `0 <= gain <= 16` (can be `0` after rounding) |
| Model thresholds (6) | `full-bw-cnt` | `1–255` (consecutive rounds without growth) |
| | `startup-loss-pct`, `loss-thresh-pct` | `0–100` (loss percentage that triggers) |
| | `min-rtt-win-ms` | `1–3600000` (min-RTT filter window, ms) |
| | `probe-rtt-ms` | `0–60000` (ProbeRTT duration, ms) |
| | `cwnd-min-target` | `1–65535` (minimum cwnd, packets) |
| Warm start (6) | `warm-cwnd-cap` | `0–4294967295` (cap from send history, packets; `0` removes the profile cap) |
| | `warm-rx-cwnd-cap` | `0–4294967295` (cap from receive history only, packets; `0` disables expansion) |
| | `warm-pacing-pct`, `warm-bdp-pct` | `0–1000` (pacing / BDP percentage during warm start) |
| | `warm-rounds` | `0–255` (maximum warm start rounds) |
| | `downgrade-pct` | `0–100` (delivery ratio percentage for downgrading the peak) |
| ECN (3) | `ecn-classic-cut-pct` | `0–90` (inflight cut per congestion event with classic ECN; `0` disables) |
| | `ecn-factor-pct` | `0–100` (inflight cut factor with AccECN and min RTT up to 5 ms; `0` disables) |
| | `ecn-thresh-pct` | `0–100` (share of AccECN marks that ends a probe; `0` disables) |
