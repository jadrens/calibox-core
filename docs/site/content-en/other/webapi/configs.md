---
title: Configuration API
sidebar_label: Configuration
sidebar_position: 3.02
description: Read, change and reload the running configuration, and manage saved overrides.
tag: API
---

# Configuration API

Reads and changes the running configuration. Nothing here writes to the YAML file.

## `GET /configs`

Returns the running configuration without secrets, users, nodes and rules.

```json
{
  "mode": "rule",
  "mode-list": ["rule", "global", "direct"],
  "log-level": "info",
  "find-process": "on-demand",
  "sniffing": false,
  "unified-delay": false,
  "allow-lan": false,
  "mixed-port": 17897,
  "socks-port": 17898,
  "persist-runtime-config": true,
  "persisted-overrides-count": 0,
  "warnings-count": 0,
  "stats": { "persist": false, "history": false, "users": true, "connections": true, "apps": false },
  "tun": {
    "enable": true,
    "device": "calibox0",
    "stack": "smoltcp",
    "mtu": 1500,
    "addresses": ["172.19.0.1/30"],
    "auto-route": true,
    "strict-route": false,
    "auto-route-lan": false,
    "route-exclude-address": [],
    "linux": {
      "route-mode": "black",
      "auto-redirect": false,
      "include-interface": [],
      "exclude-interface": [],
      "exclude-uid": [],
      "exclude-uid-range": [],
      "routing-mark": 2026,
      "auto-redirect-input-mark": 8227
    },
    "endpoint-independent-nat": false,
    "forward-icmp": "blackhole",
    "max-tcp-sessions": 8192,
    "max-udp-sessions": 2048
  },
  "dns": {
    "enable": true,
    "mode": "fake-ip",
    "ipv6": true,
    "prefer": "default",
    "dns-hijack": true,
    "ns": ["https://dns.example.org"],
    "base-ns": ["198.51.100.53"],
    "proxy-ns": [],
    "update-ns": [],
    "cache": { "algorithm": "reject", "capacity": 65536, "retention": 86400, "sliding": true, "ttl": 60 },
    "fake-ip": { "ipv4-range": ["198.18.0.0/15"], "ipv6-range": ["2001:2::/64"], "mode": "random" },
    "hosts": { "enable": false, "use-config": true, "use-system": false }
  },
  "on-unprivileged": {
    "default": "error",
    "privileged-port": { "mode": "error" },
    "adtp-ftcp": { "action": "error" },
    "tun": "error",
    "tproxy": "error",
    "socket-bind": "error",
    "icmp": "error",
    "tcp-cc": "error"
  },
  "perf": {
    "profile": "client",
    "linux": { "tcp-splice": true, "splice-pipe-bytes": 262144, "huge-pages": false, "allocator-arenas": 4, "allocator-trim": true },
    "win": { "precise-timer": true, "udp-segmentation": true, "udp-coalescing": false },
    "ip-matcher": "binary-search",
    "domain-matcher": "compact",
    "dir24-8-min-ranges": 64,
    "geoip-load-mode": "standard",
    "geosite-load-mode": "standard",
    "route-cache-min": 512,
    "route-cache-max": 512,
    "route-cache-ttl-secs": 300,
    "dynamic-scaling": false,
    "dynamic-tick-secs": 30,
    "dynamic-shrink-idle-secs": 120,
    "dns-answer-cache-min": 1024,
    "dns-answer-cache-max": 1024,
    "dns-message-cache-min": 2048,
    "dns-message-cache-max": 2048,
    "dns-max-concurrent": 1024,
    "worker-threads": 0,
    "max-blocking-threads": 32,
    "thread-stack-bytes": 4194304,
    "tokio-event-interval": 61,
    "tokio-global-queue-interval": 31,
    "relay-buffer-bytes": 65536,
    "tcp-nodelay": true,
    "tcp-listen-backlog": 1024,
    "tcp-keepalive-secs": 0,
    "tcp-recv-buffer-bytes": 0,
    "tcp-send-buffer-bytes": 0,
    "udp-recv-buffer-bytes": 524288,
    "udp-send-buffer-bytes": 524288,
    "udp-session-idle-secs": 60,
    "udp-channel-capacity": 64,
    "fullcone-max-bindings": 2048,
    "tun-tcp-buffer-bytes": 65536,
    "tun-icmp-concurrency": 256,
    "probe-concurrency": 16,
    "stats-batch-kb": 64,
    "stats-batch-ops": 32,
    "stats-max-buckets": 1024,
    "sqlite-cache-kb": 256,
    "checksum": "simd",
    "gf256-fec": "simd",
    "salamander-xor": "simd",
    "adtp-conn-window-bytes": 4194304,
    "adtp-stream-window-bytes": 1048576,
    "adtp-fec-max-window": 32,
    "adtp-replay-window": 2048
  }
}
```

| Field | Description |
| --- | --- |
| `mode`, `mode-switch-behavior`, `log-level`, `find-process`, `sniffing`, `unified-delay`, `stats` | See [`PATCH /configs`](#patch-configs) |
| `mode-list` | Available values of `mode` |
| `port`, `socks-port`, `mixed-port`, `tproxy-port` | Port of an `http`, `socks5`, `mixed` or `tproxy` inbound. Absent if there is none. With several of one type, the last one without `users` is shown, or the last one if all have `users` |
| `allow-lan` | Whether a local proxy inbound accepts other devices. Absent if there is no `http`, `https`, `socks5` or `mixed` inbound |
| `persist-runtime-config` | Whether changes are saved to `config.db` |
| `persisted-overrides-count` | Number of saved changes, see [`GET /configs/overrides`](#get-configs-overrides) |
| `warnings-count` | Number of entries in [`GET /warnings`](/docs/other/webapi/system/#get-warnings) |
| `tun` | The [TUN options](/docs/config/tun/) with `enable`, named without the prefix `enable-`. Only `enable` if TUN was never configured |
| `dns` | The main [DNS options](/docs/config/dns/). Upstream URLs are cut to scheme, host and port. `lab://` and `ts://` upstreams are not listed |
| `on-unprivileged`, `perf` | The values in effect after defaults are applied. `perf` does not include [`perf.route`](/docs/config/perf/#perf-route). Sizes are in bytes |

## `PATCH /configs`

Changes options at runtime. Send only the keys to change. The request is checked as a whole: if one key is unknown or invalid, nothing changes and the answer is `400`.

```sh
curl -X PATCH -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"mode":"global","dns":{"prefer":"ipv4"}}' \
  http://127.0.0.1:19090/configs
```

| Key | Type | Values |
| --- | --- | --- |
| `mode` | string | `rule`, `global`, `direct` |
| `mode-switch-behavior` | string | `reset-conn`, `keep-conn`, see [`config.mode-switch-behavior`](/docs/config/config/#mode-switch-behavior) |
| `log-level` | string | `debug`, `info`, `warning`, `error`, `silent` |
| `find-process` | string | `always`, `on-demand`, `off`, as in [`perf.route`](/docs/config/perf/#perf-route) |
| `sniffing` | boolean | Turns the [sniffer](/docs/config/sniffer/) on or off |
| `unified-delay` | boolean | Default for `unified` in [delay tests](/docs/other/webapi/proxies/#get-proxies-name-delay) |
| `persist-runtime-config` | boolean | Saves changes to `config.db` |
| `stats` | object | `persist`, `history`, `users`, `connections`, `apps`; all boolean. `apps` also looks up the process of every connection |
| `allow-lan` | boolean | See [Allow LAN](#allow-lan) |
| `tun` | object | See below |
| `dns` | object | See below |

| Key in `tun` | Type | Values |
| --- | --- | --- |
| `enable` | boolean | Turns TUN on or off, see [TUN without a configuration](#tun-without-a-configuration) |
| `stack` | string | `smoltcp`, `system`, `mixed` |
| `mtu` | integer | `576` to `65535` |
| `auto-route`, `linux.auto-redirect`, `strict-route`, `endpoint-independent-nat` | boolean | |
| `forward-icmp` | string | `blackhole`, `local` or `route` |

| Key in `dns` | Type | Values |
| --- | --- | --- |
| `enable`, `ipv6`, `dns-hijack` | boolean | |
| `mode` | string | `fake-ip`, `redir-host` |
| `prefer` | string | `default`, `ipv4`, `ipv6` |
| `ns`, `base-ns`, `proxy-ns`, `update-ns` | list of strings | Upstreams. Replaces the whole list |
| `cache.algorithm` | string | `reject`, `fifo`, `lru`, `lfu` |
| `fake-ip.ipv4-range`, `fake-ip.ipv6-range` | list of strings | Address pools in CIDR form |
| `fake-ip.mode` | string | `random`, `sequential` |

A dot means a nested object: `{"dns":{"cache":{"algorithm":"lru"}}}`. An empty object is an error. Boolean keys that start with `enable-` in the YAML file are accepted in that form too. Other `tun` keys can be sent while TUN is off. They are used once it is turned on.

| Status | Meaning |
| --- | --- |
| `204` | Applied |
| `400` | Unknown key, invalid value or empty body, or the resulting configuration is invalid |
| `501` | `tun.enable: false` while the TUN device comes from the host system |

**Side effects**

- `allow-lan`, `tun` and `dns` [rebuild the listeners](/docs/other/webapi/requests/#changes-that-rebuild-the-listeners) and close all connections.
- When `mode` changes to a different value, existing connections are closed if `mode-switch-behavior` is `reset-conn` (default) and kept open if it is `keep-conn`. The other keys apply at once and keep connections open.
- With `persist-runtime-config` on, changes are saved to `config.db` and applied again after a reload or restart. Turning it on also saves the changes made before.
- With it off, `mode`, `mode-switch-behavior`, `log-level`, `find-process`, `sniffing`, `unified-delay` and `stats` return to the YAML values at the next reload. `allow-lan`, `tun` and `dns` last until a restart.
- The value of `persist-runtime-config` itself is stored and takes precedence over the YAML file.

Unlike in Clash, ports cannot be changed here, and unknown keys are errors.

### Allow LAN

`allow-lan` moves `http`, `https`, `socks5` and `mixed` inbounds between loopback and all interfaces. The port stays the same. When it is turned on, an inbound on a specific LAN address stays where it is. `tproxy` and server inbounds such as VLESS are not affected. Without a suitable inbound, the answer is `400`.

> Warning: Once it is on, every device that can reach the port can use the proxy. On a public host, set `users` on the inbound or restrict the sources with a firewall first.

### TUN without a configuration

If the YAML file has no `proxy.tun`, `tun.enable: true` uses these values:

| Option | Value |
| --- | --- |
| Inbound | The first `mixed` inbound, otherwise the first `socks5`, `http` or `tproxy` one. Without any, the answer is `400` |
| `stack` | `mixed` |
| `auto-route`, `endpoint-independent-nat` | `true` |
| `addresses` | `172.19.0.1/30`, and `fdfe:dcba:9876::1/126` if the DNS answers IPv6 |

## `PUT /configs`

Reloads the configuration. Without a body, the core reads its startup file again.

```sh
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/configs
```

| Body field | Type | Description |
| --- | --- | --- |
| `path` | string | Must be the startup file. An empty string counts as absent |
| `payload` | string | A complete configuration as YAML text, used instead of the file. Relative paths in it are resolved from the directory of the startup file |
| `force` | any | Accepted for Clash clients, has no effect |

`path` and `payload` cannot be combined.

| Status | Meaning |
| --- | --- |
| `204` | The new configuration is running |
| `400` | Unknown field, another path, or invalid configuration. The previous configuration keeps running |
| `403` | `payload` or another `path` was sent while `api.secret` is not set |

**Side effects**

- The [listeners are rebuilt](/docs/other/webapi/requests/#changes-that-rebuild-the-listeners) and all connections close.
- Traffic totals start from zero unless [`stats.persist`](/docs/config/stats/) is on.
- `payload` is not written to disk. The next reload reads the startup file.
- A `payload` is used without the runtime changes to `allow-lan`, `tun` and `dns`. The saved ones stay in `config.db` and apply again after a restart. Other saved changes apply on top of the `payload`.

## `GET /configs/overrides`

Lists the changes saved in `config.db`.

```json
{
  "persist_enabled": true,
  "yaml_default": true,
  "count": 2,
  "items": [
    {
      "key": "dns.prefer",
      "category": "dns",
      "value": "ipv4",
      "base_value": "default",
      "active": true,
      "updated_at": 1798010924
    },
    {
      "key": "mode",
      "category": "general",
      "value": "global",
      "base_value": "rule",
      "active": true,
      "updated_at": 1798010924
    }
  ]
}
```

| Field | Description |
| --- | --- |
| `persist_enabled` | Whether changes are being saved now |
| `yaml_default` | `config.persist.runtime-config` from the YAML file |
| `count` | Number of `items` |
| `items[].key` | Changed option. Nested options use dots, such as `dns.cache.algorithm` |
| `items[].category` | `general`, `stats`, `tun` or `dns` |
| `items[].value` | Saved value. DNS upstream URLs are cut to scheme, host and port |
| `items[].base_value` | Value in the YAML file. Absent if it cannot be read |
| `items[].active` | Same as `persist_enabled` |
| `items[].updated_at` | Time of the change |

## `DELETE /configs/overrides`

Removes all runtime changes, saved or not, and returns to the values of the YAML file. The setting `persist-runtime-config` stays as it is. The response is the new list, in the format of `GET /configs/overrides`.

If `allow-lan`, `tun` or `dns` was changed, the [listeners are rebuilt](/docs/other/webapi/requests/#changes-that-rebuild-the-listeners).

## `DELETE /configs/overrides/{key}`

Removes one change. `key` is a key from the list. `dns` and `tun` remove all changes of that block. The response is the new list.

| Status | Meaning |
| --- | --- |
| `200` | Removed |
| `400` | Unknown key |
| `404` | This option has no change |

Keys of `allow-lan`, `tun` and `dns` [rebuild the listeners](/docs/other/webapi/requests/#changes-that-rebuild-the-listeners).
