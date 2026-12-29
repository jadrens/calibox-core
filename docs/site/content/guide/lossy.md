---
title: 高丢包线路：ADTP 与 tsubasa
sidebar_label: 高丢包线路
sidebar_position: 5
description: 丢包高时仍然保持速度，以及怎样选择外层和调整参数．
---

# 高丢包线路：ADTP 与 tsubasa

普通代理使用 TCP，丢包时会降速重传．ADTP 的 FEC 模式和 tsubasa 多发一些修复包，接收端用它们算出丢失的数据，不需要等待重传，速度也不会因随机丢包下降．

丢包低于 1% 时差别不大，先用 [DirTLS](/docs/guide/dirtls/)．

| | ADTP | tsubasa |
| --- | --- | --- |
| 安装包 | 所有版本 | 只有文件名带 `-noncommercial` 的版本 |
| 商业用途 | 可以 | **不可以** |
| 怎样使用 | 作为 VLESS、Shadowsocks 或 LFP 的传输 | 独立的入站和出站 |

两者的速度对比见[性能基准](/docs/other/benchmarks/#adtp-yu-tsubasa)．拿不准时先用 ADTP．

## 先选外层

| 网络情况 | ADTP | tsubasa |
| --- | --- | --- |
| UDP 正常，没有审查 | `adtp-udp` | `transport: udp` |
| UDP 正常，需要伪装 | `adtp-udp-quic` | `look: quic` |
| UDP 被限速或封锁 | `adtp-ftcp`，需要伪装时用 `adtp-ftcp-tls` | `transport: faketcp` |

Fake-TCP 看起来是 TCP，但需要权限：Linux 上用安装包自带的服务即可，Windows 上要以管理员身份运行．Android 没有 root 时不能使用．

判断 UDP 是否被限速：先用 `adtp-udp`，如果速度总是停在同一个数值，或晚上明显变慢，再换 `adtp-ftcp` 比较．

## ADTP

两端的 Calibox 必须是同一个版本．`openssl rand -hex 32` 生成 `<PSK>`，`uuidgen` 生成 UUID．

服务端，放行 UDP `443`：

```yaml
inbounds:
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: adtp-udp-quic
      config:
        psks: ['<PSK>']
        cipher: auto
        target: 'www.example.org:443'   # 必须是支持 HTTP/3 的网站
        mode: fec

route:
  - DST-GEOIP,LAN,REJECT
  - MATCH,DIRECT
```

客户端：

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-adtp
    type: vless
    server: '<服务器地址>'
    port: 443
    uuid: '<UUID>'
    transport:
      type: adtp-udp-quic
      config:
        sni: www.example.org            # 与 target 是同一个网站
        psk: '<PSK>'
        cipher: auto
        mode: fec

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-adtp
```

换成其他外层时，只改两端的 `transport`．例如 `adtp-ftcp`：

```yaml
transport:
  type: adtp-ftcp
  config:
    cipher: auto
    psks: ['<PSK>']      # 客户端写 psk: '<PSK>'
    mode: fec
```

> 注意：VLESS 自身不加密．外层没有 REALITY 或 TLS 时，必须设置 `cipher` 和 PSK，不要使用默认的 `none`．

### 调整

默认值适合大多数线路，先不要改．确实需要时，一次只改一项：

| 目的 | 修改 |
| --- | --- |
| 游戏和语音更稳定，不在意多用流量 | 客户端 `dial: -25` 或 `-50` |
| 节省流量 | 客户端 `dial: 25` |
| 线路有固定的限速，速度忽高忽低 | `max-rate-bps`，略低于限速值，单位为字节每秒 |
| 新连接起速慢 | `startup: aggressive`．上传由客户端设置，下载由服务端设置 |
| 丢包很低，想减少 CPU 用量 | 客户端 `mode: retransmit` |

全部参数见 [ADTP 的配置](/docs/protocols/adtp/#pei-zhi)．

## tsubasa

两端都要安装文件名带 `-noncommercial` 的版本．`openssl rand -hex 16` 可以生成口令．

服务端：

```yaml
inbounds:
  - name: tsubasa-in
    type: tsubasa
    listen: '0.0.0.0:443'
    password: '<口令>'
    transport: auto
    look: quic
    look-site: 'www.example.org:443'

route:
  - DST-GEOIP,LAN,REJECT
  - MATCH,DIRECT
```

客户端：

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-tsubasa
    type: tsubasa
    server: '<服务器地址>'
    port: 443
    password: '<口令>'
    transport: auto             # 平时用 UDP，UDP 不好时换成 Fake-TCP
    look: quic
    look-name: www.example.org

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-tsubasa
```

`transport: auto` 需要服务端同时放行 TCP 和 UDP `443`．全部参数见 [Tsubasa 出站](/docs/config/outbounds/tsubasa/)．

## 用自己的域名和证书

如果服务器有自己的域名和证书，后面跑着一个普通 HTTP 网站（例如本机的 `127.0.0.1:8080`），在服务端把 `target` 或 `look-site` 换成 `http-target`，陌生人访问 `443` 端口时就会看到你自己的证书和网站内容，网站本身不需要配置 TLS 或 HTTP/3．

ADTP 服务端（`adtp-udp-quic` 或 `adtp-ftcp-tls`）：

```yaml
    transport:
      type: adtp-udp-quic
      config:
        psks: ['<PSK>']
        cipher: auto
        http-target:
          dest: '127.0.0.1:8080'
          cert-file: /etc/ssl/site.crt
          key-file: /etc/ssl/site.key
        mode: fec
```

客户端只需把 `sni` 填成证书对应的域名（例如 `sni: site.example.org`）．

tsubasa 服务端（`look: quic` 或 `look: tls`）：

```yaml
inbounds:
  - name: tsubasa-in
    type: tsubasa
    listen: '0.0.0.0:443'
    password: '<口令>'
    transport: auto
    look: quic
    http-target:
      dest: '127.0.0.1:8080'
      cert-file: /etc/ssl/site.crt
      key-file: /etc/ssl/site.key
```

客户端把 `look-name` 填成证书对应的域名（例如 `look-name: site.example.org`）．`transport: auto` 时，陌生人无论用 UDP（HTTP/3）还是 TCP（TLS）访问 `443` 端口都能打开该网站．

## 自动选择

线路时好时坏时，把几个节点放进一个组，由 Calibox 使用延迟最低的：

```yaml
groups:
  - name: auto
    type: url-test
    proxies: [my-adtp, my-server]
    tolerance: 50               # 快 50 毫秒以上才切换
```

它只比较延迟，不测速度．更看重速度时，用 `type: fallback`，把首选的节点放在最前面．
