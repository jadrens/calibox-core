---
title: Hysteria 2 入站
sidebar_label: Hysteria 2
sidebar_position: 14.07
description: Hysteria 2 监听端，以及 TLS、混淆和 QUIC 参数．
tag: inbounds
---

# Hysteria 2 入站

```yaml
inbounds:
  - name: local-hy2
    type: hy2
    listen: '0.0.0.0:443'
    # interface-name: eth0      # 绑定网卡
    users:
      - auth: user_1
      # - user: alice           # 或引用顶层 users
    enable-udp: true
    udp-idle-timeout: 60
    enable-zero-rtt: false
    # hop-ports: '20000-20010'  # 端口跳跃
    tls:
      <!-- quote: yaml-tls-server -->

    security:
      type: none

    # --- 或混淆 ---
    # security:
    #   type: obfs
    #   config:
    #     type: salamander
    #     password: '<obfs password>'
    #     max-packet-size: 1350

    # --- 或伪装成网站 ---
    # security:
    #   type: masque
    #   config:
    #     type: string
    #     content: Hello
    #     status-code: 200
    #     headers: { content-type: text/plain }
    #   # config: { type: '404' }
    #   # config: { type: file, dir: ./www }
    #   # config: { type: proxy, url: 'http://127.0.0.1:8080', enable-rewrite-host: false, enable-x-forwarded: false, disable-cert-verify: false }

    <!-- quote: yaml-hy2-quic -->
```

Hysteria 2 入站，基于 QUIC / HTTP3，监听 UDP 端口．协议细节见 [Hysteria 2](/docs/protocols/hysteria2/)．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME`、`proxy.tun.inbound` 和 `proxy.system-proxy.inbound` 引用．

**`type`**: `string`

必填，填写 `hy2`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`users`**: `对象列表`

认证用户列表．必填，不能为空．每一项填写内联的 `auth: string`，或者用 `user` 引用顶层 `users`．

**`enable-udp`**: `boolean`

是否允许通过 QUIC Datagram 转发 UDP．默认为 `true`．

**`udp-idle-timeout`**: `integer`

UDP 会话的空闲超时，单位为秒．默认为 `60`，取值范围为 `2–600`．设为 `0` 时使用默认值．

**`enable-zero-rtt`**: `boolean`

是否允许客户端使用 0-RTT．默认为 `false`．开启后，持有会话票据的客户端可以随 `ClientHello` 发送认证请求和首包数据．

**`hop-ports`**: `string`

端口跳跃使用的附加监听端口，如 `'20000-20010'`．可选．最多展开为 `256` 个套接字．

**`tls`**: [`object`](#tls)

服务端证书配置．必填．

**`security`**: [`object`](#security)

混淆或伪装配置．默认为 `{ type: none }`．

**`quic`**: [`object`](#quic)

QUIC 拥塞控制与窗口参数．可选．

## `tls`

```yaml
tls:
  alpn: [h3]
  client-ca-file: ./certs/client-ca.pem
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
      server-names: [a.example.org, '*.a.example.org']
```

**`certs`**: `对象列表`

证书列表．必填，不能为空．

- 证书用 `cert-file` 指定文件，或用 `cert` 填写内联 PEM 行．
- 私钥用 `key-file` 或 `key` 指定．
- `server-names` 可选，省略时取证书中的 SAN / CN．

选择证书时，精确域名优先，其次是单级通配符，都不匹配时使用第一项．

**`alpn`**: `字符串列表`

TLS ALPN 列表．默认为 `[h3]`．

**`client-ca-file` / `client-ca`**: `string` / `字符串列表`

用于校验客户端证书的 CA．可选，两者只能选择一项．设置后启用 mTLS．

## `security`

| `type` | 用途 |
| --- | --- |
| `none` | 普通 Hysteria 2．默认值 |
| [`obfs`](#type-obfs) | 混淆数据包，使其不像 QUIC．客户端要使用相同的口令 |
| [`masque`](#type-masque) | 对未认证的访问者表现为普通的 HTTP/3 网站 |

<!-- quote: hy2-obfs -->

### `type: masque`

```yaml
security:
  type: masque
  config:
    type: proxy
    url: 'http://127.0.0.1:8080'
```

`config.type` 决定访问者看到的内容：

| `config.type` | 访问者看到 | 其他字段 |
| --- | --- | --- |
| `'404'` | 404 页面 | |
| `string` | 固定文本 | `content`、`status-code`（默认为 `200`）、`headers` |
| `file` | 静态网站 | `dir` |
| `proxy` | 另一个网站 | `url`（支持 `http://`、`https://` 和 `unix:`）、`enable-rewrite-host`、`enable-x-forwarded`、`disable-cert-verify` |

<!-- quote: hy2-quic -->

**`disable-chrome-parrot`**: `boolean`

是否关闭 Chrome 指纹模拟．该功能只能在客户端使用，因此服务端必须设为 `true` 或省略．
