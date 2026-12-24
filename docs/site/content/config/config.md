---
title: config / 内核配置
sidebar_position: 2
---

# config / 内核配置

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

设置内核的全局参数，包括数据目录、日志级别、进程查询、运行态持久化和在线更新．

**`data-dir`**: `string`

数据目录，存放 Geo 数据、`RULE-SET`、Lua 脚本和运行态 SQLite 库．默认为 `.`．相对路径以 YAML 配置文件所在目录为基准．

数据库列表见[数据文件](#shu-ju-wen-jian)．

**`mode`**: `string`

路由模式．默认为 `rule`．

- `rule`：按 `route` 匹配．
- `global`：全部流量走 `GLOBAL` 组．
- `direct`：全部流量直连．

**`log-level`**: `string`

日志级别．默认为 `info`．可选值为 `debug`、`info`、`warning`（别名 `warn`）、`error` 和 `silent`．设置了环境变量 `RUST_LOG` 时，以环境变量为准．

**`persist`**: [`object`](#config-persist)

哪些内容保存到 `data-dir` 中的数据库．可选．

**`enable-unified-delay`**: `boolean`

测速时是否扣除建立连接和握手的耗时，只计算一次 HTTP 往返的 RTT．默认为 `false`．

**`on-unprivileged`**: `string` | [`object`](#config-on-unprivileged)

缺少 Linux Capabilities 或 `/dev/net/tun` 权限时的回落策略，常见于 Android 非 root 环境和普通用户．默认为 `error`．

可以填写以下简写，也可以填写完整的对象：

- `error`：报错并拒绝启动．
- `degrade`：启用内置的降级策略，并输出结构化告警．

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

是否将 `PATCH /configs` 修改的运行态覆盖项保存到 `<data-dir>/config.db`．默认为 `false`．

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
| `stat.db` | 流量累计，包括有 `traffic-limit` 的用户 | 启用 [`stats.persist`](/docs/config/stats/) | 累计值和已用配额从 0 开始 |
| `fakeip.db` | Fake-IP 地址，在退出和重载时保存 | 使用 [`fake-ip`](/docs/config/dns/)，且未设置 `dns.cache.database`、`restart-ttl` 不为 `0` | 仍在使用旧地址的客户端需要重新解析 |
| `mitm.db` | 通过[接口](/docs/other/webapi/mitm/)添加的 MITM 主机和规则 | 启用 [`mitm.persist`](/docs/config/mitm/)，且启用 `api`、`mitm` 或 `capture` | 这些主机和规则丢失 |
| `cert.db` | 自动生成的 MITM CA，含私钥 | 启用 `mitm`，且未设置 `ca-cert` 和 `ca-key` | 生成新的 CA，所有设备需要重新信任 |
| `capture.db` | 抓包记录，仅在 [`capture`](/docs/config/capture/) 开启时写入 | 启用 [`capture.persist`](/docs/config/capture/)，且启用 `api`、`mitm` 或 `capture` | 记录丢失 |

有两个路径可以修改：[`dns.cache.database`](/docs/config/dns/#dns-cache) 将全部 Fake-IP 地址保存到单独的文件，取代 `fakeip.db`；[`mitm.cert-db`](/docs/config/mitm/) 取代 `cert.db`．[Tailscale 出站](/docs/config/outbounds/tailscale/)的登录状态保存在 `tailscale/<名称>/tailscale.json` 中，删除后需要重新登录．

#### 备份与删除

复制或删除文件前，请先停止 calibox．运行期间，数据库还有同名的 `-wal` 和 `-shm` 文件，它们是数据库的一部分，可能包含最新的修改．

#### 隐私数据

在 Linux 和 Android 上，只有运行 calibox 的用户可以读取这些文件．旧版本创建的文件如果可以被其他用户读取，calibox 打开后也会收紧权限．在 Windows 上，文件使用所在目录的权限．

`cert.db` 和 `tailscale.json` 含有私钥，`capture.db` 可能含有密码和 Cookie，`stat.db` 和 `fakeip.db` 会显示访问过的域名．复制和备份时请注意．设置 `capture.persist: false` 后，抓包记录不会写入磁盘．

#### 文件损坏

| 文件 | 启动时的行为 |
| --- | --- |
| `select.db`、`config.db`、`history.db`、`stat.db` | 原文件改名为 `<文件名>.corrupt`，并创建新文件 |
| `mitm.db` | 发出警告，通过接口添加的主机和规则不生效 |
| `capture.db` | 发出警告，记录仅保存在内存中 |
| `cert.db` | 发出警告．[`mitm`](/docs/config/mitm/) 关闭，HTTPS 不会被解密或改写．请恢复该文件，或删除后生成新的 CA |
| `route.db` | calibox 不会启动．请恢复或删除该文件 |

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

子项未显式配置时采用的行为．可选值为 `error` 和 `degrade`．默认为 `error`．

**`privileged-port`**: `string` | `object`

缺少 `CAP_NET_BIND_SERVICE` 时，如何处理 `< 1024` 的监听端口．对 `api`、`dns` 和 `inbounds` 生效．可选值为 `error`、`skip`、公式字符串（如 `"x + 10000"`）和对象 `{ overrides, formula, on-conflict }`．

公式是整数表达式，变量为 `x`（别名 `port`）．支持 `+ - * / %`、括号和三元比较（`< <= > >= == != ? :`）．映射结果必须落在 `1024–65535` 内．

`on-conflict` 的可选值为 `error` 和 `skip`，默认为 `error`．

**`adtp-ftcp` / `adtp-ftcp-mimic` / `adtp-ftcp-tun`**: `string` | `object`

缺少 `CAP_BPF`、`CAP_NET_ADMIN` 或 `/dev/net/tun`，或运行在非 Linux 平台时，如何处理 ADTP Fake-TCP．`adtp-ftcp` 是另外两项共同的默认值．

可选值为 `error`、`fallback-udp`（别名 `adtp-udp` 和 `udp`）、`fallback-tcp`（别名 `tcp`）和 `disable`．也可以写成对象 `{ action, port }`，其中 `port` 是可选的回落端口公式，结果必须落在 `1–65535` 内．

**`tun`**: `string`

缺少权限时如何处理 TUN．

- `error`：报错．
- `strip-route`：继承 `VpnService` 的 `tun_fd` 时，去掉内核自动路由项．
- `disable`：没有 `tun_fd` 时不启动 TUN．

**`tproxy`**: `string`

缺少 `CAP_NET_ADMIN` 时如何处理 `tproxy` 入站．可选值为 `error` 和 `skip`，后者跳过这些入站．

**`socket-bind`**: `string`

缺少 `CAP_NET_RAW` 或 `CAP_NET_ADMIN` 时，如何处理 `interface-name` 与 `routing-mark`．可选值为 `error` 和 `ignore`，后者忽略这两个字段．

**`icmp`**: `string`

缺少权限时如何处理 ICMP．可选值为 `error`、`local` 和 `blackhole`．`local` 表示在栈内模拟 Echo 回包．

**`tcp-cc`**: `string`

平台不支持按连接设置 TCP 拥塞控制时如何处理 `tcp-congestion`．可选值为 `error` 和 `kernel-default`．Linux 和 Android 支持按连接设置，算法缺失时在连接建立时回退，不受此项影响．

> 提示：每次降级都会产生一条结构化的 `RuntimeWarning`．启动时和执行 `--check` 时，告警打印到 stderr，并写入 `tracing::warn!`，可以在 `/logs` 中看到．也可以通过 `GET /warnings` 查询．`GET /configs` 会返回 `on-unprivileged` 与 `warnings-count`．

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

是否在后台定时自动更新．默认为 `false`．各更新源可以单独覆盖．

**`core` / `geoip` / `geosite` / `asn` / `ui`**: `{ url, enable-auto?, interval? }`

更新源．均为可选，互不依赖．

| 更新源 | 更新内容 |
| --- | --- |
| `core` | 内核二进制文件 |
| `geoip` | `data-dir` 中的 `geoip.dat` |
| `geosite` | `data-dir` 中的 `geosite.dat` |
| `asn` | `data-dir` 中的 `ASN.mmdb`，供 [`IP-ASN`](/docs/config/route/#asn-shu-ju-ku) 规则使用．必须是未压缩的 `.mmdb` 文件 |
| `ui` | Web 面板，格式为 ZIP |

- `url`：必填．只允许 HTTPS 或回环地址上的 HTTP，最多跟随 10 次重定向．
- `enable-auto`：单独覆盖 `updates.enable-auto`．
- `interval`：该更新源的更新间隔．默认为 `24h`，取值范围为 `1s–365d`．可以填写正整数秒，也可以使用带 `s`、`m`、`h`、`d` 或 `w` 单位的时长．

数据库通过检查后才会替换旧文件，随后重新载入规则，不断开连接．如果有规则使用某个数据库，启动内核时该文件必须已经存在．

> 注意：热重载（`PUT /configs`、`POST /restart` 或 `SIGHUP`）可以更新 `enable-auto` 与 `interval`，但不能修改已启动条目的 `url`．
