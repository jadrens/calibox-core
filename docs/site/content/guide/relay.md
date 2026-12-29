---
title: 中转与落地
sidebar_position: 3
description: 让流量先经过线路好的服务器，再从另一台服务器访问网站．
---

# 中转与落地

- **中转**：线路好、离你近的服务器，只负责转发．
- **落地**：真正访问网站的服务器，网站看到的是它的 IP．

```text
客户端 ──> 中转 ──> 落地 ──> 网站
```

直接连接落地已经够快时，不需要中转．多一台服务器会多一段延迟和一个故障点．

## 三种做法

| | 中转能看到什么 | 谁来选择落地 | 适合 |
| --- | --- | --- | --- |
| [端口转发](#duan-kou-zhuan-fa) | 只有加密的数据 | 每个落地占用一个端口 | 中转只需要转发，最简单 |
| [客户端链式代理](#ke-hu-duan-lian-shi-dai-li) | 落地的地址，看不到内容 | 客户端 | 自己有多台中转和落地，经常切换 |
| [中转上分流](#zhong-zhuan-shang-fen-liu) | 你访问的地址 | 中转的规则 | 多人共用，或两段线路用不同的协议 |

中转由别人提供时，使用前两种．两种做法都由客户端与落地直接加密．

下文假设落地已经按[部署 DirTLS](/docs/guide/dirtls/)配置好．

## 端口转发

中转把收到的数据原样发给落地．在中转上用 nftables 转发 TCP 和 UDP，`198.51.100.20` 换成落地的 IP：

```sh
sudo sysctl -w net.ipv4.ip_forward=1
sudo nft -f - <<'EOF'
table ip relay {
  chain prerouting {
    type nat hook prerouting priority dstnat;
    meta l4proto { tcp, udp } th dport 8443 dnat to 198.51.100.20:443
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    ip daddr 198.51.100.20 masquerade
  }
}
EOF
```

客户端只改 `server` 和 `port`，其他内容仍是落地的参数：

```yaml
outbounds:
  - name: landing
    type: vless
    server: relay.example.net    # 中转的地址
    port: 8443                   # 中转的端口
    # 其余与直接连接落地时相同
```

中转安装了 Docker 或启用了 `ufw` 时，还要在它们的防火墙中允许转发到落地．以上命令在重启后失效．需要长期使用时，写入 `/etc/nftables.conf` 和 `/etc/sysctl.d/`．落地看到的来源都是中转的 IP．

> 注意：伪装域名指向落地而不是中转．观察者如果查询 DNS，会发现域名不在它看到的 IP 上．中转的线路受到审查时，改用下面两种做法，让中转有自己的域名．

## 客户端链式代理

客户端先连接中转，再通过它连接落地．落地的节点用 `dialer-proxy` 指定中转：

```yaml
outbounds:
  - name: relay-a
    type: vless
    server: relay.example.net
    port: 443
    uuid: '<中转的 UUID>'
    transport:
      type: reality
      config:
        server-name: relay.example.net
        public-key: '<中转的 public-key>'
        short-id: '<中转的 short-id>'
        flow: xtls-rprx-vision

  - name: landing
    type: vless
    server: www.example.com
    port: 443
    uuid: '<落地的 UUID>'
    dialer-proxy: front          # 先经过这个组选中的节点
    transport:
      type: reality
      config:
        server-name: www.example.com
        public-key: '<落地的 public-key>'
        short-id: '<落地的 short-id>'
        flow: xtls-rprx-vision

groups:
  - name: front
    type: dialer
    proxies: [relay-a, DIRECT]   # 默认第一项．DIRECT 表示直接连接落地
    hide-and-seek: false         # 在面板中显示，方便切换

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,landing
```

只有一台中转时，可以省去 `front` 组，直接写 `dialer-proxy: relay-a`．

中转的 `route` 必须允许访问落地．`adtp-*` 传输的节点不能设置 `dialer-proxy`，但可以作为中转；全部限制见 [`dialer-proxy`](/docs/config/group/#dialer-proxy-yu-allowed-dialer-group)．

## 中转上分流

中转同时是服务端和客户端．客户端只需要知道中转，由中转决定从哪台落地出去．中转的配置：

```yaml
inbounds:
  - name: vless-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<客户端的 UUID>'
    transport:
      type: reality
      config:
        server-names: [relay.example.net]
        private-key: '<中转的 private-key>'
        short-ids: ['<中转的 short-id>']
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: '<中转的 DirTLS 密钥>'
          http-target:
            dest: '127.0.0.1:8080'
            cert-file: /etc/letsencrypt/live/relay.example.net/fullchain.pem
            key-file: /etc/letsencrypt/live/relay.example.net/privkey.pem

outbounds:
  - name: landing-us
    type: vless
    server: us.example.com
    port: 443
    uuid: '<落地的 UUID>'
    transport:
      type: reality
      config:
        server-name: us.example.com
        public-key: '<落地的 public-key>'
        short-id: '<落地的 short-id>'
        flow: xtls-rprx-vision

route:
  - DST-GEOIP,LAN,REJECT
  - DOMAIN-SUFFIX,example.org,DIRECT   # 从中转直接出去
  - MATCH,landing-us
```

- 两段线路可以用不同的协议．例如中转到落地的丢包高时，这一段改用 [ADTP](/docs/guide/lossy/)．
- 给不同的人分配不同的落地时，在顶层 [`users`](/docs/config/users/) 中定义用户，再写 `IN-USER,alice,landing-us`．
- 需要 TCP 与 TLS 延迟一致时，两段都用 LFP，见[经过中转](/docs/guide/lfp/#jing-guo-zhong-zhuan)．

## 检查

分别测试每一段，不要一开始就测试整条链：

1. 客户端直接连接落地，确认落地可用．
2. 客户端只用中转（`MATCH,relay-a`），确认中转可用．
3. 最后测试整条链．`https://www.cloudflare.com/cdn-cgi/trace` 中的 `ip` 应当是落地的地址．
