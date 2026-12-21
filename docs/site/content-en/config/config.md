---
title: config
sidebar_position: 2
---

# config

```yaml
config:
  data-dir: .
  mode: rule
  log-level: info
  find-process-mode: always
  enable-persist-runtime-config: false
  enable-save-test-history: false
  enable-unified-delay: false
  on-unprivileged:
    default: error
    privileged-port: "x + 10000"
    adtp-ftcp-mimic:
      action: fallback-udp
      port: "x + 1000"
    adtp-ftcp-tun: fallback-tcp
    tun: disable
    tproxy: skip
    socket-bind: ignore
    icmp: local
    tcp-cc: kernel-default
  updates:
    enable-auto: true
    interval: 24h
    core:
      url: 'https://updates.example.org/calibox-core'
      enable-auto: false
    geoip:
      url: 'https://updates.example.org/GeoIP.dat'
    geosite:
      url: 'https://updates.example.org/GeoSite.dat'
    ui:
      url: 'https://updates.example.org/ui.zip'
```

Global runtime parameters, data directory, logging, process lookup, persistence, and online updates.

**`data-dir`**: `string`

Default `.`. Directory for Geo data, `RULE-SET`, Lua scripts, and SQLite state (`select.db`, `config.db`, `history.db`, `stat.db`, `route.db`), resolved relative to the YAML file.

**`mode`**: `string`

Default `rule`. Values: `rule` | `global` (`GLOBAL` group) | `direct`.

**`log-level`**: `string`

Default `info`. Values: `debug` | `info` | `warning` (`warn`) | `error` | `silent`. Overridden by `RUST_LOG`.

**`find-process-mode`**: `string`

Defaults to `always` when API is enabled, otherwise `strict`; optional `off`. Reading `/proc` across UIDs under `hidepid` requires `CAP_SYS_PTRACE`.

**`enable-persist-runtime-config`**: `bool`

Default `false`. Persist `PATCH /configs` overrides in `<data-dir>/config.db`.

**`enable-save-test-history`**: `bool`

Default `false`. Persist delay test history (up to 10 entries per target) in `<data-dir>/history.db`.

**`enable-unified-delay`**: `bool`

Default `false`. Exclude TCP/TLS handshake time and measure only HTTP round-trip RTT.

**`on-unprivileged`**: `string` | [OnUnprivilegedObject](#onunprivilegedobject)

Default `error`. Unified fallback policy when required Linux capabilities or `/dev/net/tun` are unavailable (e.g., non-root Android or unprivileged desktop users). Accepts shorthand `error` (fail startup) | `degrade` (apply safe fallbacks with structured warnings) or an object block.

**`updates`**: [UpdatesObject](#updatesobject)

Optional online update configuration for core, Geo data, and Web UI.

## OnUnprivilegedObject

```yaml
config:
  on-unprivileged:
    default: error
    privileged-port:
      overrides: { 53: 1053, 80: 8080, 443: 8443 }
      formula: "x < 100 ? x + 10000 : x + 1000"
      on-conflict: error
    adtp-ftcp: fallback-udp
    adtp-ftcp-mimic:
      action: fallback-udp
      port: "x + 1000"
    adtp-ftcp-tun: fallback-tcp
    tun: disable
    tproxy: skip
    socket-bind: ignore
    icmp: local
    tcp-cc: kernel-default
```

**`default`**: `string`

Default `error`. Fallback behavior for unset fields: `error` | `degrade`.

**`privileged-port`**: `string` | `object`

Policy for listen ports `< 1024` (`api`, `dns`, `inbounds`) without `CAP_NET_BIND_SERVICE`. Accepts `error` | `skip` | formula string (e.g. `"x + 10000"`) | `{ overrides, formula, on-conflict }`. Formulas use a zero-dependency integer evaluator supporting `x` (`port`), `+ - * / %`, parentheses, and ternary comparisons (`< <= > >= == != ? :`); results must be in `1024..=65535`. `on-conflict` accepts `error` (default) | `skip`.

**`adtp-ftcp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`**: `string` | `object`

Policy for ADTP Fake-TCP when `CAP_BPF` / `CAP_NET_ADMIN` / `/dev/net/tun` (or Linux support) is missing. `adtp-ftcp` sets the shared default for both carriers. Accepts `error` | `fallback-udp` (`adtp-udp` / `udp`) | `fallback-tcp` (`tcp`) | `disable`, or `{ action, port }` (optional fallback port formula returning `1..=65535`).

**`tun`**: `string`

Values: `error` | `strip-route` (strip host-managed routing under an inherited `VpnService` `tun_fd`) | `disable`.

**`tproxy`**: `string`

Values: `error` | `skip`.

**`socket-bind`**: `string`

Values: `error` | `ignore` (drop `interface-name` / `routing-mark` when `CAP_NET_RAW`/`CAP_NET_ADMIN` is missing).

**`icmp`**: `string`

Values: `error` | `local` | `blackhole`.

**`tcp-cc`**: `string`

Values: `error` | `kernel-default` (reserved for eBPF TCP congestion control).

> Note: Every degradation emits a structured `RuntimeWarning` printed on stderr during startup/`--check`, logged via `tracing::warn!` (`/logs`), and exposed at `GET /warnings` (plus `on-unprivileged` and `warnings-count` in `GET /configs`).

## UpdatesObject

```yaml
config:
  updates:
    enable-auto: true
    interval: 24h
    core:
      url: 'https://updates.example.org/calibox-core'
      enable-auto: false
      interval: 7d
    geoip:
      url: 'https://updates.example.org/GeoIP.dat'
    geosite:
      url: 'https://updates.example.org/GeoSite.dat'
    ui:
      url: 'https://updates.example.org/ui.zip'
```

**`enable-auto`**: `bool`

Default `false`. Enables background scheduled updates.

**`interval`**: `int` | `string`

Default `24h`. Range `1s..=365d` using `s`/`m`/`h`/`d`/`w` or integer seconds.

**`core` / `geoip` / `geosite` / `ui`**: `{ url, enable-auto?, interval? }`

`url` allows HTTPS or loopback HTTP only (max 10 redirects). `geoip` and `geosite` must be configured as a pair.

> Note: Hot reload (`PUT /configs`, `POST /restart`, `SIGHUP`) may update `enable-auto` and `interval` but forbids changing the `url` of active entries.
