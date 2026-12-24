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
  persist:
    test-history: false
    runtime-config: false
    route: true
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
    core:
      url: 'https://updates.example.org/calibox-core'
      enable-auto: false
    geoip:
      url: 'https://updates.example.org/GeoIP.dat'
    geosite:
      url: 'https://updates.example.org/GeoSite.dat'
    asn:
      url: 'https://updates.example.org/ASN.mmdb'
    ui:
      url: 'https://updates.example.org/ui.zip'
```

Global settings for the data directory, logging, persistence and online updates.

**`data-dir`**: `string`

The directory for Geo data, `RULE-SET` files, Lua scripts and SQLite databases. Default value is `.`. Relative paths are resolved from the directory of the YAML file.

The databases are listed in [Data files](#data-files).

**`mode`**: `string`

The routing mode. Default value is `rule`. Available values:

- `rule`: follows the routing rules.
- `global`: sends all traffic to the `GLOBAL` group.
- `direct`: connects directly.

**`log-level`**: `string`

The log level. Default value is `info`. Available values: `debug`, `info`, `warning` (alias `warn`), `error`, `silent`. The `RUST_LOG` environment variable overrides this option.

**`persist`**: [`object`](#config-persist)

What is saved to databases in `data-dir`. Optional.

**`enable-unified-delay`**: `boolean`

Whether delay tests exclude the TCP and TLS handshakes and count only the HTTP round trip. Default value is `false`.

**`on-unprivileged`**: `string` | [`object`](#config-on-unprivileged)

What to do when a required Linux capability or `/dev/net/tun` is not available, for example on non-root Android or for an unprivileged desktop user. Default value is `error`.

The value is either an object or one of these strings:

- `error`: startup fails.
- `degrade`: safe fallbacks are applied and structured warnings are reported.

**`updates`**: [`object`](#config-updates)

Online updates for the core, Geo data and the web UI. Optional.

## `config.persist`

```yaml
config:
  persist:
    test-history: false
    runtime-config: false
    route: true
```

**`test-history`**: `boolean`

Whether to save delay test results to `<data-dir>/history.db`. Up to 10 entries are kept per target. Default value is `false`.

**`runtime-config`**: `boolean`

Whether to save changes made through `PATCH /configs` to `<data-dir>/config.db`. Default value is `false`.

**`route`**: `boolean`

Whether to save route rules added through the [API](/docs/other/webapi/rules/) to `<data-dir>/route.db`. Default value is `true`. When set to `false`, an existing file is not used, and new rules are kept until calibox exits.

### Data files

Runtime data is kept in SQLite files in [`data-dir`](#data-dir). They are created when they are needed, and `--check` does not create any.

| File | Content | Created | If you delete it |
| --- | --- | --- | --- |
| `select.db` | The selected members of groups and dialers | Always | Groups start with their default |
| `route.db` | Route rules added through the [API](/docs/other/webapi/rules/) | With [`persist.route`](#config-persist) | These rules are gone |
| `config.db` | Changes made through [`PATCH /configs`](/docs/other/webapi/configs/) | With [`persist.runtime-config`](#config-persist) | The YAML file applies again |
| `history.db` | Results of delay tests | With [`persist.test-history`](#config-persist) | The history is empty |
| `stat.db` | Traffic totals, also of users with a `traffic-limit` | With [`stats.persist`](/docs/config/stats/) | Totals and used quotas start at 0 |
| `fakeip.db` | Fake-IP addresses, saved on exit and reload | With [`fake-ip`](/docs/config/dns/), unless `dns.cache.database` is set or `restart-ttl` is `0` | Clients that still use an old address have to look it up again |
| `mitm.db` | MITM hosts and rules added through the [API](/docs/other/webapi/mitm/) | With [`mitm.persist`](/docs/config/mitm/), if `api`, `mitm` or `capture` is enabled | These hosts and rules are gone |
| `cert.db` | The generated MITM CA with its private key | With `mitm` enabled, unless `ca-cert` and `ca-key` are set | A new CA is created, and every device has to trust it again |
| `capture.db` | Recorded requests, only while [`capture`](/docs/config/capture/) is on | With [`capture.persist`](/docs/config/capture/), if `api`, `mitm` or `capture` is enabled | The records are gone |

Two paths can be changed: [`dns.cache.database`](/docs/config/dns/#dns-cache) keeps all Fake-IP addresses in a file of its own instead of `fakeip.db`, and [`mitm.cert-db`](/docs/config/mitm/) replaces `cert.db`. A [Tailscale outbound](/docs/config/outbounds/tailscale/) keeps its login in `tailscale/<name>/tailscale.json`; without it, the device has to log in again.

#### Backup and deletion

Stop calibox before you copy or delete a file. While it runs, a database also has a `-wal` and a `-shm` file with the same name; these belong to it and can contain the latest changes.

#### Private data

On Linux and Android, only the user that runs calibox can read these files. This also applies to files that an older version made readable for others, once calibox opens them. On Windows, they have the permissions of the directory.

`cert.db` and `tailscale.json` contain private keys, `capture.db` can contain passwords and cookies, and `stat.db` and `fakeip.db` show which domains were visited. Keep this in mind for copies and backups. With `capture.persist: false`, recorded requests are never written to disk.

#### Damaged files

| File | What happens at startup |
| --- | --- |
| `select.db`, `config.db`, `history.db`, `stat.db` | The file is renamed to `<name>.corrupt` and a new one is created |
| `mitm.db` | A warning. Hosts and rules from the API are off |
| `capture.db` | A warning. Records are kept in memory only |
| `cert.db` | A warning. [`mitm`](/docs/config/mitm/) is off, so HTTPS is neither decrypted nor rewritten. Restore the file, or delete it to get a new CA |
| `route.db` | Calibox does not start. Restore the file or delete it |

## `config.on-unprivileged`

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

The behavior of fields that are not set. Available values: `error`, `degrade`. Default value is `error`.

**`privileged-port`**: `string` | `object`

How to handle listen ports `< 1024` in `api`, `dns` and `inbounds` without `CAP_NET_BIND_SERVICE`. Accepts `error`, `skip`, a formula string such as `"x + 10000"`, or an object `{ overrides, formula, on-conflict }`.

Formulas are evaluated on integers. They support `x` (alias `port`), `+ - * / %`, parentheses and ternary comparisons (`< <= > >= == != ? :`). The result must be in `1024–65535`. `on-conflict` accepts `error` (default) or `skip`.

**`adtp-ftcp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`**: `string` | `object`

How to handle ADTP Fake-TCP when `CAP_BPF`, `CAP_NET_ADMIN`, `/dev/net/tun` or Linux support is missing. `adtp-ftcp` sets the default for both carriers. Available values:

- `error`
- `fallback-udp`, with the aliases `adtp-udp` and `udp`
- `fallback-tcp`, with the alias `tcp`
- `disable`

The object form is `{ action, port }`. `port` is an optional formula for the fallback port, and its result must be in `1–65535`.

**`tun`**: `string`

How to handle TUN when privileges are missing. Available values: `error`, `strip-route`, `disable`. `strip-route` removes the routing options that the host manages when `tun_fd` is inherited from a `VpnService`.

**`tproxy`**: `string`

How to handle TPROXY inbounds when privileges are missing. Available values: `error`, `skip`.

**`socket-bind`**: `string`

How to handle socket binding options when `CAP_NET_RAW`/`CAP_NET_ADMIN` is missing. Available values: `error`, `ignore`. `ignore` drops `interface-name` and `routing-mark`.

**`icmp`**: `string`

How to handle ICMP when privileges are missing. Available values: `error`, `local`, `blackhole`.

**`tcp-cc`**: `string`

How to handle `tcp-congestion` on platforms without per-connection TCP congestion control. Available values: `error`, `kernel-default`. Linux and Android support it and fall back when a connection is set up if the algorithm is missing, so this option does not affect them.

> Note: Each fallback produces a structured `RuntimeWarning`. It is printed to stderr during startup and `--check`, logged through `tracing::warn!` (visible in `/logs`), and listed by `GET /warnings`. `GET /configs` also returns `on-unprivileged` and `warnings-count`.

## `config.updates`

```yaml
config:
  updates:
    enable-auto: true
    core:
      url: 'https://updates.example.org/calibox-core'
      enable-auto: false
      interval: 7d
    geoip:
      url: 'https://updates.example.org/GeoIP.dat'
      interval: 24h
    geosite:
      url: 'https://updates.example.org/GeoSite.dat'
      interval: 12h
    asn:
      url: 'https://updates.example.org/ASN.mmdb'
      interval: 7d
    ui:
      url: 'https://updates.example.org/ui.zip'
      interval: 30d
```

**`enable-auto`**: `boolean`

Whether to run scheduled updates in the background. Default value is `false`. Each source can override it.

**`core` / `geoip` / `geosite` / `asn` / `ui`**: `{ url, enable-auto?, interval? }`

The update sources. All are optional and independent of each other.

| Source | Updates |
| --- | --- |
| `core` | The core binary |
| `geoip` | `geoip.dat` in `data-dir` |
| `geosite` | `geosite.dat` in `data-dir` |
| `asn` | `ASN.mmdb` in `data-dir`, for [`IP-ASN`](/docs/config/route/#asn-database) rules. The file must be an uncompressed `.mmdb` |
| `ui` | The web UI, from a ZIP file |

- `url`: Required. Must use HTTPS, or HTTP on a loopback address. At most 10 redirects are followed.
- `enable-auto`: Overrides `updates.enable-auto` for this source.
- `interval`: The time between updates of this source. Default value is `24h`. Accepts integer seconds or a string with the unit `s`, `m`, `h`, `d` or `w`. The valid range is `1s–365d`.

A database is checked before it replaces the old file, and the rules are reloaded without closing connections. If a rule needs a database, the file must already exist when the core starts.

> Warning: A hot reload (`PUT /configs`, `POST /restart` or `SIGHUP`) can change `enable-auto` and `interval`. It cannot change the `url` of an active entry.
