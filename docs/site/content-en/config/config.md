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

**`updates`**: [UpdatesObject](#updatesobject)

Optional online update configuration for core, Geo data, and Web UI.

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
