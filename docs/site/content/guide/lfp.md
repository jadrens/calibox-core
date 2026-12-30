---
title: LFP：让 TCP 与 TLS 延迟一致
sidebar_label: LFP
sidebar_position: 4
description: 网站无法用 TCP 与 TLS 的延迟差判断代理，外层用 REALITY 或 QUIC 伪装．
---

# LFP：让 TCP 与 TLS 延迟一致

使用普通代理时，网站的 TCP 连接由代理服务器应答，TLS 握手却由你的电脑应答．两者的延迟不同，网站可以据此判断中间有代理．LFP 直接传输 IP 数据包，两种延迟都是从你到网站的完整延迟．原理见 [LFP](/docs/protocols/lfp/)．

只有在意这一点时才需要 LFP．它的 TCP 握手要走完全程，新连接比 [DirTLS](/docs/guide/dirtls/) 慢．

| 外层 | 适合 |
| --- | --- |
| [REALITY](#wai-ceng-yong-reality) | 丢包不高的线路，或 UDP 被限速的网络 |
| [QUIC 伪装](#wai-ceng-yong-quic-wei-zhuang) | 丢包较高，而 UDP 正常的线路 |

外层是 TCP 时，丢包会让内外两层同时重传，速度明显下降．QUIC 伪装使用 ADTP，由它补齐丢包，没有这个问题．

## 服务端要求

- Linux 5.2 及以上，有 `/dev/net/tun`．部分 OpenVZ 和容器类的服务器没有．
- 用安装包自带的 systemd 服务运行即可，它已有 `CAP_NET_ADMIN`．
- 安装了 Docker 或启用了 `ufw` 时，放行 LFP 的网卡：

  ```sh
  sudo iptables -I FORWARD -i lfp0 -j ACCEPT
  sudo iptables -I FORWARD -o lfp0 -j ACCEPT
  ```

- 默认使用 `10.213.0.0/16` 作为隧道内的地址．服务器的内网与它重叠时，用 [`pool`](/docs/config/inbounds/lfp/) 换一段．

## 外层用 REALITY

用 `calibox-core keygen reality`、`openssl rand -hex 4` 和 `uuidgen` 生成密钥、`short-id` 和 UUID．

服务端：

```yaml
inbounds:
  - name: lfp-in
    type: lfp
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-names: [www.example.org]
        target: 'www.example.org:443'
        private-key: '<private-key>'
        short-ids: ['<short-id>']

route:
  - MATCH,DIRECT
```

客户端：

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-lfp
    type: lfp
    server: '<服务器地址>'
    port: 443
    uuid: '<UUID>'
    dns: ['tls://1.1.1.1']       # 通过隧道解析域名，得到离服务器近的地址
    transport:
      type: reality
      config:
        server-name: www.example.org
        public-key: '<public-key>'
        short-id: '<short-id>'

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-lfp
```

LFP 的 `reality` 不能设置 `flow` 和 `ext`，因此不能使用 DirTLS 和 `http-target`．想使用自己的域名时，把 `target` 指向自己的 HTTPS 网站，例如本机 nginx 的 `127.0.0.1:8443`．

## 外层用 QUIC 伪装

外观是 Chrome 访问网站的 QUIC 连接．`openssl rand -hex 32` 生成 `<PSK>`．服务器要放行 UDP `443`．

服务端：

```yaml
inbounds:
  - name: lfp-in
    type: lfp
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: adtp-udp-quic
      config:
        psks: ['<PSK>']
        cipher: auto
        target: 'www.example.org:443'   # 必须是支持 HTTP/3 的网站

route:
  - MATCH,DIRECT
```

客户端只有 `transport` 不同：

```yaml
outbounds:
  - name: my-lfp
    type: lfp
    server: '<服务器地址>'
    port: 443
    uuid: '<UUID>'
    dns: ['tls://1.1.1.1']
    transport:
      type: adtp-udp-quic
      config:
        sni: www.example.org            # 与 target 是同一个网站
        psk: '<PSK>'
        cipher: auto
```

`target` 最好就在服务器所在的 IP 上，否则查询 DNS 就能发现．限速或封锁 QUIC 的网络会同样对待它．

## 保持延迟一致

以下情况会让服务端重新建立 TCP 连接，延迟又变得不一致：

- 服务端的规则选中了 `DIRECT`、`wireguard` 和 `lfp` 以外的出站．
- 服务端开启了 [`mitm`](/docs/config/mitm/)，或 [`sniffer`](/docs/config/sniffer/) 需要读取该连接．
- 用户设置了流量配额，或连接使用了 [`qos`](/docs/config/qos/)．

因此服务端的规则越简单越好．分流写在客户端．

想让网站看到系统自己的 TCP 指纹，而不是 Calibox 协议栈的，客户端要使用 [TUN](/docs/guide/routing/#jie-guan-zheng-tai-dian-nao)，并且不开启 `linux.auto-redirect`．

## 经过中转

中转用 LFP 入站接收，再用 LFP 出站送到落地，TCP 数据包原样通过，延迟仍然一致：

```yaml
inbounds:
  - name: lfp-in
    type: lfp
    listen: '0.0.0.0:443'
    users:
      - uuid: '<客户端的 UUID>'
    transport:
      type: reality
      config:
        server-names: [www.example.org]
        target: 'www.example.org:443'
        private-key: '<中转的 private-key>'
        short-ids: ['<中转的 short-id>']

outbounds:
  - name: landing
    type: lfp
    server: '<落地的地址>'
    port: 443
    uuid: '<落地的 UUID>'
    transport:
      type: reality
      config:
        server-name: www.example.org
        public-key: '<落地的 public-key>'
        short-id: '<落地的 short-id>'

route:
  - MATCH,landing
```

也可以用[端口转发](/docs/guide/relay/#duan-kou-zhuan-fa)或[客户端链式代理](/docs/guide/relay/#ke-hu-duan-lian-shi-dai-li)，它们不影响 LFP．
