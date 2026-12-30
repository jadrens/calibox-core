---
title: 配置接口
sidebar_label: 配置
sidebar_position: 3.02
description: 读取、修改和重载运行中的配置，管理已保存的修改．
tag: API
---

# 配置接口

读取和修改运行中的配置．这里的接口都不会改写 YAML 文件．

## `GET /configs`

返回运行中的配置，不含密钥、用户、节点和规则．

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

| 字段 | 说明 |
| --- | --- |
| `mode`、`mode-switch-behavior`、`log-level`、`find-process`、`sniffing`、`unified-delay`、`stats` | 见 [`PATCH /configs`](#patch-configs) |
| `mode-list` | `mode` 的可用值 |
| `port`、`socks-port`、`mixed-port`、`tproxy-port` | `http`、`socks5`、`mixed`、`tproxy` 入站的端口．没有这类入站时不返回．同类有多个时，取最后一个没有 `users` 的入站．都有 `users` 时取最后一个 |
| `allow-lan` | 本地代理入站是否接受其他设备．没有 `http`、`https`、`socks5`、`mixed` 入站时不返回 |
| `persist-runtime-config` | 是否把修改保存到 `config.db` |
| `persisted-overrides-count` | 已保存的修改数，见 [`GET /configs/overrides`](#get-configs-overrides) |
| `warnings-count` | [`GET /warnings`](/docs/other/webapi/system/#get-warnings) 的条目数 |
| `tun` | [TUN 选项](/docs/config/tun/)和 `enable`．选项名不带 `enable-` 前缀．从未配置 TUN 时只有 `enable` |
| `dns` | 主要的 [DNS 选项](/docs/config/dns/)．上游 URL 只保留协议、主机和端口．不列出 `lab://` 和 `ts://` 上游 |
| `on-unprivileged`、`perf` | 套用默认值后实际生效的值．`perf` 不含 [`perf.route`](/docs/config/perf/#perf-route)．缓冲区等大小以字节为单位 |

## `PATCH /configs`

在运行时修改选项．只需发送要改的键．请求作为整体检查：只要有一个键未知或无效，就不做任何修改，并返回 `400`．

```sh
curl -X PATCH -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"mode":"global","dns":{"prefer":"ipv4"}}' \
  http://127.0.0.1:19090/configs
```

| 键 | 类型 | 可用值 |
| --- | --- | --- |
| `mode` | string | `rule`、`global`、`direct` |
| `mode-switch-behavior` | string | `reset-conn`、`keep-conn`，见 [`config.mode-switch-behavior`](/docs/config/config/#mode-switch-behavior) |
| `log-level` | string | `debug`、`info`、`warning`、`error`、`silent` |
| `find-process` | string | `always`、`on-demand`、`off`，见 [`perf.route`](/docs/config/perf/#perf-route) |
| `sniffing` | boolean | 开关[嗅探](/docs/config/sniffer/) |
| `unified-delay` | boolean | [测速](/docs/other/webapi/proxies/#get-proxies-name-delay)参数 `unified` 的默认值 |
| `persist-runtime-config` | boolean | 是否把修改保存到 `config.db` |
| `stats` | object | `persist`、`history`、`users`、`connections`、`apps`，都是 boolean．`apps` 还会查找每个连接的进程 |
| `allow-lan` | boolean | 见[允许局域网](#yun-xu-ju-yu-wang) |
| `tun` | object | 见下表 |
| `dns` | object | 见下表 |

| `tun` 中的键 | 类型 | 可用值 |
| --- | --- | --- |
| `enable` | boolean | 开关 TUN，见[没有配置 TUN 时](#mei-you-pei-zhi-tun-shi) |
| `stack` | string | `smoltcp`、`system`、`mixed` |
| `mtu` | integer | `576` 到 `65535` |
| `auto-route`、`linux.auto-redirect`、`strict-route`、`endpoint-independent-nat` | boolean | |
| `forward-icmp` | string | `blackhole`、`local` 或 `route` |

| `dns` 中的键 | 类型 | 可用值 |
| --- | --- | --- |
| `enable`、`ipv6`、`dns-hijack` | boolean | |
| `mode` | string | `fake-ip`、`redir-host` |
| `prefer` | string | `default`、`ipv4`、`ipv6` |
| `ns`、`base-ns`、`proxy-ns`、`update-ns` | list of strings | 上游．替换整个列表 |
| `cache.algorithm` | string | `reject`、`fifo`、`lru`、`lfu` |
| `fake-ip.ipv4-range`、`fake-ip.ipv6-range` | list of strings | CIDR 形式的地址池 |
| `fake-ip.mode` | string | `random`、`sequential` |

点号表示嵌套的对象：`{"dns":{"cache":{"algorithm":"lru"}}}`．空对象会报错．YAML 中以 `enable-` 开头的布尔键，也可以按那种写法发送．TUN 关闭时也可以发送 `tun` 的其他键，开启后生效．

| 状态码 | 含义 |
| --- | --- |
| `204` | 已生效 |
| `400` | 键未知、值无效、请求体为空，或修改后的配置无效 |
| `501` | TUN 设备由宿主系统提供时，发送了 `tun.enable: false` |

**副作用**

- `allow-lan`、`tun` 和 `dns` 会[重建监听](/docs/other/webapi/requests/#chong-jian-jian-ting-de-cao-zuo)，断开所有连接．
- 修改 `mode`（且新旧值不同）时，若 `mode-switch-behavior` 为 `reset-conn`（默认）会断开已有连接，为 `keep-conn` 则保持连接不变．其他键立即生效，连接保持不变．
- `persist-runtime-config` 开启时，修改保存到 `config.db`，重载或重启后继续生效．开启它时，之前做过的修改也会一并保存．
- 关闭时，`mode`、`mode-switch-behavior`、`log-level`、`find-process`、`sniffing`、`unified-delay` 和 `stats` 在下次重载时恢复为 YAML 中的值．`allow-lan`、`tun` 和 `dns` 保持到重启为止．
- `persist-runtime-config` 本身的值会保存，并优先于 YAML 文件．

与 Clash 不同，这里不能修改端口，未知的键会报错．

### 允许局域网

`allow-lan` 把 `http`、`https`、`socks5`、`mixed` 入站在回环地址和所有网卡之间切换，端口不变．开启时，已绑定具体局域网地址的入站不变．`tproxy` 和 VLESS 等服务端入站不受影响．没有合适的入站时返回 `400`．

> 警告：开启后，能访问这个端口的设备都可以使用代理．公网机器应先给入站设置 `users`，或用防火墙限制来源．

### 没有配置 TUN 时

YAML 文件中没有 `proxy.tun` 时，`tun.enable: true` 使用以下值：

| 选项 | 值 |
| --- | --- |
| 入站 | 第一个 `mixed` 入站，没有时依次为 `socks5`、`http`、`tproxy`．都没有时返回 `400` |
| `stack` | `mixed` |
| `auto-route`、`endpoint-independent-nat` | `true` |
| `addresses` | `172.19.0.1/30`，DNS 启用 IPv6 时还有 `fdfe:dcba:9876::1/126` |

## `PUT /configs`

重载配置．没有请求体时，核心重新读取启动时的配置文件．

```sh
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/configs
```

| 请求体字段 | 类型 | 说明 |
| --- | --- | --- |
| `path` | string | 只能是启动时的配置文件．空字符串视为没有 |
| `payload` | string | YAML 文本形式的完整配置，代替文件．其中的相对路径以启动配置文件所在目录为准 |
| `force` | 任意 | 为 Clash 客户端保留，没有作用 |

`path` 和 `payload` 不能同时使用．

| 状态码 | 含义 |
| --- | --- |
| `204` | 新配置已运行 |
| `400` | 字段未知、路径不是启动文件，或配置无效．继续运行之前的配置 |
| `403` | 未设置 `api.secret` 时传入了 `payload` 或非启动配置文件路径 |

**副作用**

- [重建监听](/docs/other/webapi/requests/#chong-jian-jian-ting-de-cao-zuo)，断开所有连接．
- 流量累计从零开始，除非开启了 [`stats.persist`](/docs/config/stats/)．
- `payload` 不写入磁盘，下次重载仍读取启动文件．
- 使用 `payload` 时，运行时对 `allow-lan`、`tun` 和 `dns` 的修改不生效．其中已保存的仍留在 `config.db` 中，重启后再次生效．其他已保存的修改会叠加在 `payload` 上．

## `GET /configs/overrides`

列出保存在 `config.db` 中的修改．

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

| 字段 | 说明 |
| --- | --- |
| `persist_enabled` | 当前是否保存修改 |
| `yaml_default` | YAML 文件中的 `config.persist.runtime-config` |
| `count` | `items` 的条目数 |
| `items[].key` | 修改过的选项．嵌套的选项用点号连接，如 `dns.cache.algorithm` |
| `items[].category` | `general`、`stats`、`tun` 或 `dns` |
| `items[].value` | 保存的值．DNS 上游 URL 只保留协议、主机和端口 |
| `items[].base_value` | YAML 文件中的值．无法读取时不返回 |
| `items[].active` | 与 `persist_enabled` 相同 |
| `items[].updated_at` | 修改时间 |

## `DELETE /configs/overrides`

删除所有运行时修改，包括没有保存的，恢复为 YAML 文件中的值．`persist-runtime-config` 的设置不变．响应为新的列表，格式与 `GET /configs/overrides` 相同．

如果修改过 `allow-lan`、`tun` 或 `dns`，会[重建监听](/docs/other/webapi/requests/#chong-jian-jian-ting-de-cao-zuo)．

## `DELETE /configs/overrides/{key}`

删除一项修改．`key` 为列表中的键．`dns` 和 `tun` 表示删除整块的修改．响应为新的列表．

| 状态码 | 含义 |
| --- | --- |
| `200` | 已删除 |
| `400` | 键未知 |
| `404` | 这个选项没有修改 |

属于 `allow-lan`、`tun` 和 `dns` 的键会[重建监听](/docs/other/webapi/requests/#chong-jian-jian-ting-de-cao-zuo)．
