---
title: config
sidebar_position: 2
---

# config

```yaml typical
config:
  data-dir: .       # Folder of databases, Geo data and rule files
  mode: rule        # Choose the outbound by the rules in route
  log-level: info
```

```yaml full
config:
  data-dir: .                                    # Directory for databases, Geo data, rule files and scripts. Default: .
  mode: rule                                     # rule | global | direct. Default: rule
  mode-switch-behavior: reset-conn               # reset-conn | keep-conn. Default: reset-conn
  log-level: info                                # debug | info | warning | error | silent. Default: info
  # test-semirtt: false                          # Delay tests leave out the handshakes. Default: false
  # persist:
  #   test-history: false                        # Save delay test results. Default: false
  #   runtime-config: false                      # Save changes from PATCH /configs. Default: false
  #   route: true                                # Save route rules added through the API. Default: true
  # on-unprivileged:                             # If a privilege is missing: this object, error or degrade. Default: error
  #   default: error                             # error | degrade. For the fields below that are not set. Default: error
  #   privileged-port: error                     # error | skip | 'x + 10000' | object. Default: same as default
  #   adtp-ftcp:                                 # This object or error | fallback-udp | fallback-tcp | disable. Default: same as default
  #     action: fallback-udp                     # Required
  #     port: 'x + 1000'                         # New port. Default: port unchanged
  #   tun: error                                 # error | strip-route | disable. Default: same as default
  #   tproxy: error                              # error | skip. Default: same as default
  #   socket-bind: error                         # error | ignore. Default: same as default
  #   icmp: error                                # error | local | blackhole. Default: same as default
  #   tcp-cc: error                              # error | kernel-default. Default: same as default
  # updates:
  #   core:                                      # The core itself. Default for each source: not updated
  #     url: 'https://example.org/calibox-core'  # HTTPS. Required
  #     interval: 24h                            # 1s-365d, or a number of seconds. 0 = never. Default: 24h
  #   geoip:                                     # geoip.dat. Same fields as core
  #     url: 'https://example.org/GeoIP.dat'
  #   geosite:                                   # geosite.dat. Same fields as core
  #     url: 'https://example.org/GeoSite.dat'
  #   geoapp:                                    # geoapp.dat. Same fields as core
  #     url: 'https://example.org/geoapp.dat'
  #   asn:                                       # ASN.mmdb. Same fields as core
  #     url: 'https://example.org/ASN.mmdb'
  #   ui:                                        # Web dashboard. Same fields as core
  #     url: 'https://example.org/ui.zip'
```

Global settings for the data directory, logging, persistence, missing privileges and online updates. All fields are optional.

**`data-dir`**: `string`

The directory for Geo data, `RULE-SET` files, Lua scripts and SQLite databases. Default value is `.`. Relative paths are resolved from the directory of the YAML file.

The databases are listed in [Data files](#data-files).

**`mode`**: `string`

The routing mode. Default value is `rule`. Available values:

- `rule`: follows the routing rules.
- `global`: sends all traffic to the `GLOBAL` group.
- `direct`: connects directly.

**`mode-switch-behavior`**: `string`

How existing TCP/UDP connections are handled when `mode` (`rule`, `global`, `direct`) changes. Default value is `reset-conn`. Available values:

- `reset-conn`: disconnects existing connections so applications reconnect using the new mode.
- `keep-conn`: keeps existing connections on their original outbounds; only new connections use the new mode.

**`log-level`**: `string`

The log level. Default value is `info`. Available values: `debug`, `info`, `warning` (alias `warn`), `error`, `silent`. The environment variable `RUST_LOG` replaces it for the output on the console, but not for the log in the API.

**`persist`**: [`object`](#config-persist)

What is saved to databases in `data-dir`. Optional.

**`test-semirtt`**: `boolean`

Whether delay tests exclude the TCP and TLS handshakes and count only the HTTP round trip. Default value is `false`.

**`on-unprivileged`**: `string` | [`object`](#config-on-unprivileged)

What to do when a required Linux capability or `/dev/net/tun` is not available, for example on Android without root or for a normal desktop user. Default value is `error`.

The value is either an object or one of these strings:

- `error`: calibox does not start.
- `degrade`: calibox starts without the features that need the privilege, or with a replacement, and reports a warning for each. See [the list](#config-on-unprivileged).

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

Whether to save changes made through [`PATCH /configs`](/docs/other/webapi/configs/) to `<data-dir>/config.db`. Default value is `false`. Saved changes take precedence over the YAML file.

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
| `stat.db` | Traffic totals, also of users with a `traffic-limit`, and the traffic history | With [`stats.persist`](/docs/config/stats/) | Totals and used quotas start at 0, and the history is empty |
| `fakeip.db` | Fake-IP addresses, saved on exit and reload. Removed once they are loaded | With [`fake-ip`](/docs/config/dns/), unless `dns.cache.database` is set or `restart-ttl` is `0` | Clients that still use an old address have to look it up again |
| `mitm.db` | MITM hosts and rules added through the [API](/docs/other/webapi/mitm/) | With [`mitm.persist`](/docs/config/mitm/), if `api`, `mitm` or `capture` is enabled | These hosts and rules are gone |
| `cert.db` | The generated MITM CA with its private key | With `mitm` enabled, unless `ca-cert` and `ca-key` are set | A new CA is created, and every device has to trust it again |
| `capture.db` | Recorded requests, only while [`capture`](/docs/config/capture/) is on | With [`capture.persist`](/docs/config/capture/), if `api`, `mitm` or `capture` is enabled | The records are gone |

Two paths can be changed: [`dns.cache.database`](/docs/config/dns/#dns-cache) keeps all Fake-IP addresses in a file of its own instead of `fakeip.db`, and [`mitm.cert-db`](/docs/config/mitm/) replaces `cert.db`. A [Tailscale outbound](/docs/config/outbounds/tailscale/) keeps its login in `tailscale/<name>/tailscale.json`; without it, the device has to log in again.

#### Backup and deletion

Stop calibox before you copy or delete a file. While it runs, a database also has a `-wal` and a `-shm` file with the same name; these belong to it and can contain the latest changes.

#### Private data

On Linux and Android, only the user that runs calibox can read these files. If others can read an existing file, calibox changes its permissions when it opens the file. On Windows, they have the permissions of the directory.

`cert.db` and `tailscale.json` contain private keys, `capture.db` can contain passwords and cookies, and `stat.db` and `fakeip.db` show which domains were visited, with [`stats.history`](/docs/config/stats/) also when. Keep this in mind for copies and backups. With `capture.persist: false`, recorded requests are never written to disk.

#### Damaged files

| File | What happens at startup |
| --- | --- |
| `select.db`, `config.db`, `history.db`, `stat.db` | The file is renamed to `<name>.corrupt` and a new one is created |
| `mitm.db` | A warning. Hosts and rules from the API are off |
| `capture.db` | A warning. Records are kept in memory only |
| `cert.db` | A warning. [`mitm`](/docs/config/mitm/) is off, so HTTPS is neither decrypted nor rewritten. Restore the file, or delete it to get a new CA |
| `route.db`, `dns.cache.database` | Calibox does not start. Restore the file or delete it |
| `fakeip.db` | A warning. The saved addresses are not used |

## `config.on-unprivileged`

```yaml
config:
  on-unprivileged:
    default: error
    privileged-port:
      overrides: { 53: 1053, 80: 8080, 443: 8443 }
      formula: "x < 100 ? x + 10000 : x + 1000"
      on-conflict: error
    adtp-ftcp:
      action: fallback-udp
      port: "x + 1000"
    tun: disable
    tproxy: skip
    socket-bind: ignore
    icmp: local
    tcp-cc: kernel-default
```

**`default`**: `string`

The behavior of fields that are not set. Available values: `error`, `degrade`. Default value is `error`. With `degrade`, these values are used:

| Field | Value with `degrade` |
| --- | --- |
| `privileged-port` | `53` becomes `1053`, `80` becomes `8080`, `443` becomes `8443`, other ports `x + 10000` |
| `adtp-ftcp` | `fallback-udp` |
| `tun` | `disable` |
| `tproxy` | `skip` |
| `socket-bind` | `ignore` |
| `icmp` | `local` |
| `tcp-cc` | `kernel-default` |

**`privileged-port`**: `string` | `object`

How to handle listen ports `< 1024` in `api`, `dns` and `inbounds` without `CAP_NET_BIND_SERVICE`. Accepts `error`, `skip`, a formula string such as `"x + 10000"`, or an object `{ overrides, formula, on-conflict }` with at least one of `overrides` and `formula`. `overrides` lists new ports for single ports; the formula is used for all others.

Formulas are evaluated on integers. They support `x` (alias `port`), `+ - * / %`, parentheses and ternary comparisons (`< <= > >= == != ? :`). The new port must be in `1024–65535`. `on-conflict` decides what happens if it is already used in the configuration: `error` (default) or `skip`.

**`adtp-ftcp`**: `string` | `object`

How to handle `adtp-ftcp` and `adtp-ftcp-tls` when the system or missing privileges rule out every mode that [`ftcp-mode`](/docs/config/outbounds/vless/#type-adtp-ftcp) allows. If one mode is available, it is used and this setting has no effect. On Windows it applies without administrator rights, without the driver files, if the system refuses the driver, or on an `adtp-ftcp-tls` inbound (which supports only Linux). macOS supports none of the modes, so it always applies there. Available values:

- `error`
- `fallback-udp`: uses ADTP over UDP (`adtp-udp`). When the node was `adtp-ftcp-tls`, `sni`, `target` and Fake-TCP options are stripped so no invalid field blocks startup, a warning is logged, and the **TLS 1.3 wire disguise is lost** (an inbound also loses `target` relaying; traffic becomes plain `adtp-udp`, which the peer must accept).
- `fallback-tcp`: uses a normal TCP connection. A node without encryption of its own is disabled instead, so that nothing is sent in plaintext. When the node was `adtp-ftcp-tls`, `sni`, `target` and Fake-TCP options are stripped and a warning notes that the ADTP TLS disguise is lost.
- `disable`: leaves out the inbound or disables the outbound.

The object form is `{ action, port }`. `port` is an optional formula for the port of `fallback-udp` or `fallback-tcp`, and its result must be in `1–65535`.

**`tun`**: `string`

How to handle TUN when privileges are missing. Available values:

- `error`
- `strip-route`: only for a device opened by an Android `VpnService`, where the app manages the routes. The route options are removed. Without such a device, it is the same as `error`.
- `disable`: starts without TUN. Wrong TUN options are still an error. With a device from `VpnService`, it is the same as `strip-route`.

**`tproxy`**: `string`

How to handle TPROXY inbounds when privileges are missing. Available values: `error`, `skip`.

**`socket-bind`**: `string`

How to handle `interface-name` without `CAP_NET_RAW` and `routing-mark` without `CAP_NET_ADMIN`, including `dns.interface-name`. Available values: `error`, `ignore`. `ignore` leaves out the option.

**`icmp`**: `string`

How to handle [`proxy.tun.forward-icmp`](/docs/config/tun/) when privileges are missing. Available values: `error`, `local`, `blackhole`. The last two replace the value of `forward-icmp`.

**`tcp-cc`**: `string`

How to handle `tcp-congestion` on platforms without per-connection TCP congestion control. Available values: `error`, `kernel-default`. When omitted, the default `bbr` of DirTLS falls back as with `kernel-default`, and all other cases follow `default`; setting `tcp-cc: error` rejects it too. Linux and Android support it and fall back when a connection is set up if the algorithm is missing, so this option does not affect them. On Windows, outbounds need administrator rights and [`tcp-cc-win.sys`](/docs/config/outbounds/direct/#tcp-congestion), and this option always applies to inbounds.

> Note: Each fallback produces a warning. It is written to the log, printed by `--check` and listed by `GET /warnings`.

## `config.updates`

```yaml
config:
  updates:
    core:
      url: 'https://updates.example.org/calibox-core'
      interval: 0
    geoip:
      url: 'https://updates.example.org/GeoIP.dat'
      interval: 24h
    geosite:
      url: 'https://updates.example.org/GeoSite.dat'
      interval: 12h
    geoapp:
      url: 'https://updates.example.org/geoapp.dat'
      interval: 7d
    asn:
      url: 'https://updates.example.org/ASN.mmdb'
      interval: 7d
    ui:
      url: 'https://updates.example.org/ui.zip'
      interval: 30d
```

**`core` / `geoip` / `geosite` / `geoapp` / `asn` / `ui`**: `{ url, interval? }`

The update sources. All are optional and independent of each other. Each is updated in the background, except with `interval: 0`.

| Source | Updates |
| --- | --- |
| `core` | The core binary. The new one is tested with `--check` first |
| `geoip` | `geoip.dat` in `data-dir` |
| `geosite` | `geosite.dat` in `data-dir` |
| `geoapp` | `geoapp.dat` in `data-dir` |
| `asn` | `ASN.mmdb` in `data-dir`, for [`IP-ASN`](/docs/config/route/#asn-database) rules. The file must be an uncompressed `.mmdb` |
| `ui` | The web dashboard in [`api.ui`](/docs/config/api/), from a ZIP file. The directory is replaced, so it must not contain anything else |

If `data-dir` lacks one of these databases, the file of the same name next to the core program is used. Updates are always written to `data-dir`.

- `url`: Required. Must use HTTPS (including every redirect target), and must not contain a user name or password. At most 10 redirects are followed.
- `interval`: The time between updates of this source. Default value is `24h`. `0` means never; an update through the API still works. Accepts integer seconds or a string with the units `s`, `m`, `h`, `d` and `w`, such as `12h` or `1d12h`. The valid range is `1s–365d`.

A database is checked before it replaces the old file, and the rules are reloaded without closing connections. If a rule needs a database that is not in `data-dir`, the core downloads it when it starts, reloads or runs `--check`: from the source above, or without one through jsDelivr from [v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) (`geoip`, `geosite`), [jadrens/geoapp](https://github.com/jadrens/geoapp) (`geoapp`) and [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) (`asn`), or from GitHub if jsDelivr cannot be reached. The log shows the progress. If the download fails, the configuration is rejected.

> Warning: A hot reload (`PUT /configs`, `POST /restart` or `SIGHUP`) can change `interval` for any source, and can add, remove or change the `url` of the database sources (`geoip`, `geosite`, `geoapp`, `asn`). It cannot add or remove `core` or `ui`, or change their `url`; this requires a restart.
