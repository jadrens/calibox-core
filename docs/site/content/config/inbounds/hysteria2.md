---
title: Hysteria 2 入站
sidebar_label: Hysteria 2
sidebar_position: 14.07
description: Hysteria 2 监听端，以及 TLS、混淆和 QUIC 参数．
tag: inbounds
---

# Hysteria 2 入站

```yaml typical
inbounds:
  - name: local-hy2
    type: hy2
    listen: '0.0.0.0:443'
    users:
      - auth: '<auth password>'   # 客户端的口令
    tls:
      certs:
        - cert-file: ./certs/fullchain.pem
          key-file: ./certs/key.pem
```

```yaml full
inbounds:
  - name: local-hy2                             # 名称，不能重复．必填
    type: hy2                                   # 必填
    listen: '0.0.0.0:443'                       # IP:port 或列表，UDP．必填
    # interface-name: eth0                      # 绑定网卡．默认：不绑定
    users:                                      # 至少一个
      - auth: '<auth password>'                 # 客户端的口令
      # - user: alice                           # 或引用顶层 users
    # allow-udp: true                           # 转发 UDP．默认：true
    # udp-idle-timeout: 60                      # 秒，2-600．默认：60
    # ext:                                      # 超出 Hysteria 2 基本协议的参数．默认：无
    #   send-earlydata: false                   # 接受首包中的数据．默认：false
    #   # hop-ports: '20000-20010'              # 端口跳跃的附加端口．默认：无
    # <!-- quote: yaml-hy2-quic -->
    #   disable-chrome-parrot: true             # 仅用于客户端，因此只能为 true．默认：true

    tls:                                          # 必填
      <!-- quote: yaml-tls-server -->
      # alpn: [h3]                                # 默认：[h3]

    # security:                                 # 默认：type 为 none
    #   type: none                              # none | obfs | masque

    # security:                                 # 混淆．security 只能选择一种
    #   type: obfs
    #   config:
    #     type: salamander                      # salamander | header．必填
    #     password: '<obfs password>'           # 4-4096 字节，与客户端相同．必填
    #     # header: srtp                        # srtp | wechat | dtls | utp | wireguard．默认：无
    #     # max-packet-size: 1400               # 1208-65507．默认：不限制

    # security:                                 # 对其他访问者表现为网站
    #   type: masque
    #   config:
    #     type: string                          # '404' | string | file | proxy．默认：'404'
    #     content: Hello                        # 用于 string．默认：空
    #     status-code: 200                      # 用于 string，200-599，233 除外．默认：200
    #     # headers: { X-Custom: value }        # 用于 string．默认：无
    #     # dir: ./www                          # 用于 file，必填
    #     # url: 'http://127.0.0.1:8080'        # 用于 proxy：http、https 或 unix，必填
    #     # rewrite-host: false                 # 用于 proxy，发送 url 的 Host．默认：false
    #     # x-forwarded: false                  # 用于 proxy，添加 X-Forwarded-*．默认：false
    #     # disable-cert-verify: false          # 用于 proxy．默认：false
```

Hysteria 2 入站，基于 QUIC / HTTP3，监听 UDP 端口．协议细节见 [Hysteria 2](/docs/protocols/hysteria2/)．

**`name`**: `string`

入站名称．必填，不能重复．供 `IN-NAME` 和 `proxy.tun.inbound` 引用．

**`type`**: `string`

必填，填写 `hy2`．

**`listen`**: `字符串或字符串列表`

监听地址，格式为 `IP:port`．必填．可以写[多个端口](/docs/config/inbounds/#duo-ge-duan-kou)．端口 `< 1024` 时需要 `CAP_NET_BIND_SERVICE`．

**`interface-name`**: `string`

监听套接字绑定的网卡名，长度为 `1–15` 字节．可选．通过 `SO_BINDTODEVICE` 绑定，需要 `CAP_NET_RAW`．绑定不同网卡的入站可以使用相同端口．

**`users`**: `对象列表`

认证用户列表．必填，不能为空．每一项填写 `auth: string`，或者用 `user` 引用顶层 [`users`](/docs/config/users/)，使用其 `password`．

**`allow-udp`**: `boolean`

是否允许通过 QUIC Datagram 转发 UDP．默认为 `true`．

**`udp-idle-timeout`**: `integer`

UDP 会话的空闲超时，单位为秒．默认为 `60`，取值范围为 `2–600`．设为 `0` 时使用默认值．

**`tls`**: [`object`](#tls)

服务端证书配置．必填．

**`security`**: [`object`](#security)

混淆或伪装配置．默认为 `{ type: none }`．

**`ext`**: [`object`](#ext)

超出 Hysteria 2 基本协议的参数．可选．

**`quic`**: [`object`](#quic)

QUIC 拥塞控制与窗口参数．可选．

## `tls`

```yaml typical
tls:
  certs:
    - cert-file: ./certs/fullchain.pem
      key-file: ./certs/key.pem
```

```yaml full
tls:
  <!-- quote: yaml-tls-server -->
  # alpn: [h3]                                # 默认：[h3]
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

```yaml typical
security:
  type: masque
  config:
    type: proxy                    # 向访问者展示另一个网站
    url: 'http://127.0.0.1:8080'
```

```yaml full
security:
  type: masque
  config:
    type: string                          # '404' | string | file | proxy．默认：'404'
    content: Hello                        # 用于 string．默认：空
    status-code: 200                      # 用于 string，200-599，233 除外．默认：200
    # headers: { X-Custom: value }        # 用于 string．默认：无
    # dir: ./www                          # 用于 file，必填
    # url: 'http://127.0.0.1:8080'        # 用于 proxy：http、https 或 unix，必填
    # rewrite-host: false                 # 用于 proxy，发送 url 的 Host．默认：false
    # x-forwarded: false                  # 用于 proxy，添加 X-Forwarded-*．默认：false
    # disable-cert-verify: false          # 用于 proxy．默认：false
```

`config.type` 决定访问者看到的内容．省略 `config` 时为 `'404'`：

| `config.type` | 访问者看到 | 其他字段 |
| --- | --- | --- |
| `'404'` | 404 页面 | |
| `string` | 固定文本 | `content`、`status-code`（`200–599`，不能为 `233`，默认为 `200`）、`headers`（不能包含 `connection`、`transfer-encoding` 和 `content-length`） |
| `file` | 静态网站 | `dir` |
| `proxy` | 另一个网站 | `url`（支持 `http://`、`https://` 和 `unix:`）、`rewrite-host`、`x-forwarded`、`disable-cert-verify` |

## `quic`

```yaml typical
quic:
  congestion: bbr
  bbr-profile: standard
```

```yaml full
<!-- quote: yaml-hy2-quic -->
  disable-chrome-parrot: true             # 仅用于客户端，因此只能为 true．默认：true
```

<!-- quote: hy2-quic -->

**`disable-chrome-parrot`**: `boolean`

是否关闭 Chrome 指纹模拟．该功能只能在客户端使用，因此服务端必须设为 `true` 或省略．

## `ext`

```yaml
ext:                                      # 超出 Hysteria 2 基本协议的参数．默认：无
  send-earlydata: false                   # 接受首包中的数据．默认：false
  # hop-ports: '20000-20010'              # 端口跳跃的附加端口．默认：无
```

超出 Hysteria 2 基本协议的参数，对端不一定支持．

**`send-earlydata`**: `boolean`

是否允许客户端使用 0-RTT．默认为 `false`．开启后，持有会话票据的客户端可以随 `ClientHello` 发送认证请求和首包数据．

**`hop-ports`**: `string`

端口跳跃使用的附加监听端口，如 `'20000-20010'`．可选．最多展开为 `256` 个套接字．
