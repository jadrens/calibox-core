---
title: config / 内核配置
sidebar_position: 2
---

# config / 内核配置

```yaml typical
config:
  data-dir: .       # 数据库、Geo 数据和规则文件的目录
  mode: rule        # 按 route 的规则选择出站
  log-level: info
```

```yaml full
config:
  data-dir: .                                    # 存放数据库、Geo 数据、规则文件和脚本的目录．默认：.
  mode: rule                                     # rule | global | direct．默认：rule
  mode-switch-behavior: reset-conn               # reset-conn | keep-conn．默认：reset-conn
  log-level: info                                # debug | info | warning | error | silent．默认：info
  # test-semirtt: false                          # 测速时不计握手耗时．默认：false
  # persist:
  #   test-history: false                        # 保存测速结果．默认：false
  #   runtime-config: false                      # 保存通过 PATCH /configs 做的修改．默认：false
  #   route: true                                # 保存通过 API 添加的路由规则．默认：true
  # on-unprivileged:                             # 缺少权限时的处理：此对象、error 或 degrade．默认：error
  #   default: error                             # error | degrade．用于以下未设置的字段．默认：error
  #   privileged-port: error                     # error | skip | 'x + 10000' | 对象．默认：同 default
  #   adtp-ftcp:                                 # 此对象，或 error | fallback-udp | fallback-tcp | disable．默认：同 default
  #     action: fallback-udp                     # 必填
  #     port: 'x + 1000'                         # 新端口．默认：端口不变
  #   tun: error                                 # error | strip-route | disable．默认：同 default
  #   tproxy: error                              # error | skip．默认：同 default
  #   socket-bind: error                         # error | ignore．默认：同 default
  #   icmp: error                                # error | local | blackhole．默认：同 default
  #   tcp-cc: error                              # error | kernel-default．默认：同 default
  # updates:
  #   core:                                      # 内核本身．各更新源默认：不更新
  #     url: 'https://example.org/calibox-core'  # HTTPS．必填
  #     interval: 24h                            # 1s-365d 或秒数，0 为从不自动更新．默认：24h
  #   geoip:                                     # geoip.dat．字段同 core
  #     url: 'https://example.org/GeoIP.dat'
  #   geosite:                                   # geosite.dat．字段同 core
  #     url: 'https://example.org/GeoSite.dat'
  #   geoapp:                                    # geoapp.dat．字段同 core
  #     url: 'https://example.org/geoapp.dat'
  #   asn:                                       # ASN.mmdb．字段同 core
  #     url: 'https://example.org/ASN.mmdb'
  #   ui:                                        # Web 面板．字段同 core
  #     url: 'https://example.org/ui.zip'
```

数据目录、日志、持久化、权限不足时的处理和在线更新等全局设置．所有字段均可选．

**`data-dir`**: `string`

数据目录，存放 Geo 数据、`RULE-SET`、Lua 脚本和运行态 SQLite 库．默认为 `.`．相对路径以 YAML 配置文件所在目录为基准．

数据库列表见[数据文件](#shu-ju-wen-jian)．

**`mode`**: `string`

路由模式．默认为 `rule`．

- `rule`：按 `route` 匹配．
- `global`：全部流量走 `GLOBAL` 组．
- `direct`：全部流量直连．

**`mode-switch-behavior`**: `string`

切换 `mode`（`rule`、`global`、`direct`）时，如何处理已有的 TCP/UDP 连接．默认为 `reset-conn`．

- `reset-conn`：断开已有连接，由应用重新连接并按新模式路由．
- `keep-conn`：已有连接继续使用旧出站，新连接按新模式路由．

**`log-level`**: `string`

日志级别．默认为 `info`．可选值为 `debug`、`info`、`warning`（别名 `warn`）、`error` 和 `silent`．设置环境变量 `RUST_LOG` 时，控制台输出以该变量为准，API 中的日志不受影响．

**`persist`**: [`object`](#config-persist)

哪些内容保存到 `data-dir` 中的数据库．可选．

**`test-semirtt`**: `boolean`

测速时是否扣除建立连接和握手的耗时，只计算一次 HTTP 往返的 RTT．默认为 `false`．

**`on-unprivileged`**: `string` | [`object`](#config-on-unprivileged)

缺少所需的 Linux capability 或 `/dev/net/tun` 时如何处理，常见于没有 root 的 Android 和普通桌面用户．默认为 `error`．

可以填写对象，也可以填写以下字符串：

- `error`：calibox 不会启动．
- `degrade`：停用或替换需要特权的功能后启动，并逐项发出警告．见[列表](#config-on-unprivileged)．

**`updates`**: [`object`](#config-updates)

内核、Geo 数据库和 Web 面板的在线更新配置．可选．

## `config.persist`

```yaml
config:
  persist:
    test-history: false
    runtime-config: false
    route: true
```

**`test-history`**: `boolean`

是否将节点和策略组的测速历史保存到 `<data-dir>/history.db`．默认为 `false`．每个目标最多保留 10 条．

**`runtime-config`**: `boolean`

是否将通过 [`PATCH /configs`](/docs/other/webapi/configs/) 做的修改保存到 `<data-dir>/config.db`．默认为 `false`．已保存的修改优先于 YAML 文件．

**`route`**: `boolean`

是否将通过[接口](/docs/other/webapi/rules/)添加的路由规则保存到 `<data-dir>/route.db`．默认为 `true`．设为 `false` 时不使用已有的文件，新规则保留到 calibox 退出为止．

### 数据文件

运行时数据保存在 [`data-dir`](#data-dir) 下的 SQLite 文件中，在需要时创建．`--check` 不会创建任何文件．

| 文件 | 内容 | 何时创建 | 删除后 |
| --- | --- | --- | --- |
| `select.db` | 策略组和前置节点的选择 | 始终 | 各组使用默认选择 |
| `route.db` | 通过[接口](/docs/other/webapi/rules/)添加的路由规则 | 启用 [`persist.route`](#config-persist) | 这些规则丢失 |
| `config.db` | 通过 [`PATCH /configs`](/docs/other/webapi/configs/) 做的修改 | 启用 [`persist.runtime-config`](#config-persist) | 恢复为 YAML 中的配置 |
| `history.db` | 测速结果 | 启用 [`persist.test-history`](#config-persist) | 历史为空 |
| `stat.db` | 流量累计，包括有 `traffic-limit` 的用户，以及流量历史 | 启用 [`stats.persist`](/docs/config/stats/) | 累计值和已用配额从 0 开始，历史为空 |
| `fakeip.db` | Fake-IP 地址，在退出和重载时保存，载入后删除 | 使用 [`fake-ip`](/docs/config/dns/)，且未设置 `dns.cache.database`、`restart-ttl` 不为 `0` | 仍在使用旧地址的客户端需要重新解析 |
| `mitm.db` | 通过[接口](/docs/other/webapi/mitm/)添加的 MITM 主机和规则 | 启用 [`mitm.persist`](/docs/config/mitm/)，且启用 `api`、`mitm` 或 `capture` | 这些主机和规则丢失 |
| `cert.db` | 自动生成的 MITM CA，含私钥 | 启用 `mitm`，且未设置 `ca-cert` 和 `ca-key` | 生成新的 CA，所有设备需要重新信任 |
| `capture.db` | 抓包记录，仅在 [`capture`](/docs/config/capture/) 开启时写入 | 启用 [`capture.persist`](/docs/config/capture/)，且启用 `api`、`mitm` 或 `capture` | 记录丢失 |

有两个路径可以修改：[`dns.cache.database`](/docs/config/dns/#dns-cache) 将全部 Fake-IP 地址保存到单独的文件，取代 `fakeip.db`；[`mitm.cert-db`](/docs/config/mitm/) 取代 `cert.db`．[Tailscale 出站](/docs/config/outbounds/tailscale/)的登录状态保存在 `tailscale/<名称>/tailscale.json` 中，删除后需要重新登录．

#### 备份与删除

复制或删除文件前，请先停止 calibox．运行期间，数据库还有同名的 `-wal` 和 `-shm` 文件，它们是数据库的一部分，可能包含最新的修改．

#### 隐私数据

在 Linux 和 Android 上，只有运行 calibox 的用户可以读取这些文件．如果已有文件可以被其他用户读取，calibox 打开时会修改其权限．在 Windows 上，文件使用所在目录的权限．

`cert.db` 和 `tailscale.json` 含有私钥，`capture.db` 可能含有密码和 Cookie，`stat.db` 和 `fakeip.db` 会显示访问过的域名，启用 [`stats.history`](/docs/config/stats/) 时还会显示访问时间．复制和备份时请注意．设置 `capture.persist: false` 后，抓包记录不会写入磁盘．

#### 文件损坏

| 文件 | 启动时的行为 |
| --- | --- |
| `select.db`、`config.db`、`history.db`、`stat.db` | 原文件改名为 `<文件名>.corrupt`，并创建新文件 |
| `mitm.db` | 发出警告，通过接口添加的主机和规则不生效 |
| `capture.db` | 发出警告，记录仅保存在内存中 |
| `cert.db` | 发出警告．[`mitm`](/docs/config/mitm/) 关闭，HTTPS 不会被解密或改写．请恢复该文件，或删除后生成新的 CA |
| `route.db`、`dns.cache.database` | calibox 不会启动．请恢复或删除该文件 |
| `fakeip.db` | 发出警告，不使用保存的地址 |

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

未设置的字段采用的行为．可选值为 `error` 和 `degrade`．默认为 `error`．设为 `degrade` 时使用以下值：

| 字段 | `degrade` 时的值 |
| --- | --- |
| `privileged-port` | `53` 改为 `1053`，`80` 改为 `8080`，`443` 改为 `8443`，其他端口为 `x + 10000` |
| `adtp-ftcp` | `fallback-udp` |
| `tun` | `disable` |
| `tproxy` | `skip` |
| `socket-bind` | `ignore` |
| `icmp` | `local` |
| `tcp-cc` | `kernel-default` |

**`privileged-port`**: `string` | `object`

缺少 `CAP_NET_BIND_SERVICE` 时，如何处理 `< 1024` 的监听端口．对 `api`、`dns` 和 `inbounds` 生效．可选值为 `error`、`skip`、公式字符串（如 `"x + 10000"`）和对象 `{ overrides, formula, on-conflict }`．对象中至少要有 `overrides` 和 `formula` 之一．`overrides` 为单个端口指定新端口，其余端口使用公式．

公式是整数表达式，变量为 `x`（别名 `port`）．支持 `+ - * / %`、括号和三元比较（`< <= > >= == != ? :`）．新端口必须在 `1024–65535` 内．

`on-conflict` 决定新端口在配置中已被使用时如何处理：`error`（默认）或 `skip`．

**`adtp-ftcp`**: `string` | `object`

[`ftcp-mode`](/docs/config/outbounds/vless/#type-adtp-ftcp) 允许的方式因系统或权限而全部不可用时，如何处理 `adtp-ftcp` 和 `adtp-ftcp-tls`．只要有一种可用，就使用它，不采用该设置．在 Windows 上，没有管理员权限、缺少驱动文件或系统拒绝加载驱动时，该设置生效（Windows 下的 `adtp-ftcp-tls` 入站也不支持，同样按该设置处理）．macOS 不支持任何一种，因此该设置总是生效．

可选值：

- `error`：报错．
- `fallback-udp`：改用基于 UDP 的 ADTP（`adtp-udp`）．如果原节点为 `adtp-ftcp-tls`，会自动移除 `sni`、`target` 等专有字段以避免残留字段导致启动失败，打印警告，并**失去 TLS 1.3 线上伪装**（入站同时失去向 `target` 的转发，流量变成普通的 `adtp-udp`，对端也必须接受 `adtp-udp`）．
- `fallback-tcp`：改用普通 TCP 连接．自身没有加密的节点会被停用，以免发送明文；若原节点为 `adtp-ftcp-tls`，同样移除 `sni`、`target` 等专有字段并打印失去 ADTP TLS 伪装的警告．
- `disable`：跳过入站或停用出站．

也可以写成对象 `{ action, port }`，其中 `port` 是 `fallback-udp` 或 `fallback-tcp` 的端口公式，可选，结果必须在 `1–65535` 内．

**`tun`**: `string`

缺少权限时如何处理 TUN．

- `error`：报错．
- `strip-route`：仅用于 Android `VpnService` 打开的设备，此时路由由应用管理，因此去掉路由选项．没有这种设备时与 `error` 相同．
- `disable`：不启动 TUN，但 TUN 选项有误时仍会报错．使用 `VpnService` 的设备时与 `strip-route` 相同．

**`tproxy`**: `string`

缺少 `CAP_NET_ADMIN` 时如何处理 `tproxy` 入站．可选值为 `error` 和 `skip`，后者跳过这些入站．

**`socket-bind`**: `string`

缺少 `CAP_NET_RAW` 时如何处理 `interface-name`，以及缺少 `CAP_NET_ADMIN` 时如何处理 `routing-mark`，包括 `dns.interface-name`．可选值为 `error` 和 `ignore`，后者忽略这两个字段．

**`icmp`**: `string`

缺少权限时如何处理 [`proxy.tun.forward-icmp`](/docs/config/tun/)．可选值为 `error`、`local` 和 `blackhole`．后两者会取代 `forward-icmp` 的值．

**`tcp-cc`**: `string`

平台不支持按连接设置 TCP 拥塞控制时如何处理 `tcp-congestion`．可选值为 `error` 和 `kernel-default`．未设置此字段时，DirTLS 的默认 `bbr` 按 `kernel-default` 回退，其余情况同 `default`；显式设为 `error` 时同样报错．Linux 和 Android 支持按连接设置，算法缺失时在连接建立时回退，不受此项影响．Windows 的出站需要管理员权限和 [`tcp-cc-win.sys`](/docs/config/outbounds/direct/#tcp-congestion)，入站总是受此项影响．

> 提示：每次降级都会产生一条警告．警告会写入日志，由 `--check` 打印，也可以通过 `GET /warnings` 查询．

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

更新源．均为可选，互不依赖．设置后在后台定时更新，`interval: 0` 时除外．

| 更新源 | 更新内容 |
| --- | --- |
| `core` | 内核二进制文件．替换前先用 `--check` 测试新文件 |
| `geoip` | `data-dir` 中的 `geoip.dat` |
| `geosite` | `data-dir` 中的 `geosite.dat` |
| `geoapp` | `data-dir` 中的 `geoapp.dat` |
| `asn` | `data-dir` 中的 `ASN.mmdb`，供 [`IP-ASN`](/docs/config/route/#asn-shu-ju-ku) 规则使用．必须是未压缩的 `.mmdb` 文件 |
| `ui` | [`api.ui`](/docs/config/api/) 中的 Web 面板，格式为 ZIP．整个目录会被替换，因此其中不能存放其他文件 |

`data-dir` 中没有某个规则数据库时，使用内核程序所在目录中的同名文件．更新总是写入 `data-dir`．

- `url`：必填．只允许 HTTPS（包括所有重定向目标），不能包含用户名或密码．最多跟随 10 次重定向．
- `interval`：该更新源的更新间隔．默认为 `24h`，`0` 表示从不自动更新，此时仍可通过 API 手动更新．取值范围为 `1s–365d`．可以填写正整数秒，也可以使用带 `s`、`m`、`h`、`d` 和 `w` 单位的时长，如 `12h` 或 `1d12h`．

数据库通过检查后才会替换旧文件，随后重新载入规则，不断开连接．如果规则需要的数据库不在 `data-dir` 中，内核会在启动、重载和运行 `--check` 时下载它：使用上面设置的来源；没有设置时通过 jsDelivr 使用 [v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)（`geoip`、`geosite`）、[jadrens/geoapp](https://github.com/jadrens/geoapp)（`geoapp`）和 [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip)（`asn`），jsDelivr 无法访问时改从 GitHub 下载．下载进度写入日志．下载失败时配置报错．

> 注意：热重载（`PUT /configs`、`POST /restart` 或 `SIGHUP`）可以修改所有更新源的 `interval`，也可以增减数据库更新源（`geoip`、`geosite`、`geoapp`、`asn`）或修改其 `url`；但不能增减 `core` 和 `ui` 或修改它们的 `url`，这些修改需要重启．
