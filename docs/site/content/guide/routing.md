---
title: 分流
sidebar_position: 7
description: 从一份能直接使用的配置开始，按网站、应用和用户选择出口．
---

# 分流

`route` 从上到下检查，使用第一条命中的规则．写在前面的优先，最后一条必须是 `MATCH`，处理其余的所有连接．

## 从这份配置开始

国内直连，其余走代理．把 `my-server` 换成自己的节点，写法见 [DirTLS](/docs/guide/dirtls/)：

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

dns:
  enable: true
  ns:
    - 'https://dns.alidns.com/dns-query'
    - '223.5.5.5'                           # 也用来解析上一行的域名

outbounds:
  - name: my-server
    type: ss2022
    server: '<服务器地址>'
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: '<密码>'

groups:
  - name: proxy
    type: select
    proxies: [my-server, DIRECT]            # 可以在面板中切换

route:
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'       # 局域网
  - 'GEOSITE,category-ads-all,REJECT'       # 广告
  - 'GEOSITE,cn,DIRECT'                     # 国内的域名
  - 'DST-GEOIP,CN,DIRECT'                   # 国内的 IP
  - 'MATCH,proxy'                           # 其余全部
```

首次启动时会自动下载 `geosite.dat` 和 `geoip.dat`．

## 规则的顺序

按这个顺序写，既不容易出错，也更快：

1. 必须直连或拦截的：局域网、广告．
2. 自己指定的网站和应用．
3. 大的分类：`GEOSITE,cn`．
4. 按 IP 的规则：`DST-GEOIP,CN`．
5. `MATCH`．

目标是域名时，IP 规则要先解析域名．加上 `no-resolve` 后不会解析，只检查目标本来就是 IP 的连接．把 IP 规则放在域名规则之后，可以少做很多解析．

## 指定网站

```yaml
route:
  - 'DOMAIN,api.example.org,DIRECT'               # 只有这个域名
  - 'DOMAIN-SUFFIX,example.org,proxy'             # 包括所有子域名
  - 'DOMAIN-KEYWORD,tracker,REJECT'               # 域名中包含这个词
  - 'GEOSITE,netflix,streaming'                   # 整理好的列表
```

列表的名称见 [v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) 和 [domain-list-community](https://github.com/v2fly/domain-list-community/tree/master/data)．

自己的列表较长时，放进单独的文件．文件在 `data-dir` 中，每条规则不写目标：

```yaml
# <data-dir>/lists/work.yaml
payload:
  - 'DOMAIN-SUFFIX,example.com'
  - 'DOMAIN-SUFFIX,example.net'
```

```yaml
route:
  - 'RULE-SET,lists/work.yaml,DIRECT'
```

## 指定应用

```yaml
route:
  - 'PROCESS-NAME,steam,DIRECT'                    # Linux
  - 'PROCESS-NAME,chrome.exe,proxy'                # Windows
  - 'PROCESS-NAME,com.android.chrome,proxy'        # Android 写包名
```

只能识别本机的应用．路由器上不知道其他设备的流量来自哪个应用，改为按设备的 IP：`SRC-IP-CIDR,192.168.1.20/32,proxy`．

## 指定用户

服务端可以给每个人不同的出口：

```yaml
users:
  - name: alice
    uuid: '<alice 的 UUID>'
  - name: bob
    uuid: '<bob 的 UUID>'

inbounds:
  - name: vless-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - user: alice
      - user: bob
    # transport 见部署 DirTLS

route:
  - 'IN-USER,alice,landing-us'
  - 'MATCH,DIRECT'
```

## 组合条件

```yaml
route:
  - 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'    # 禁用 QUIC，让浏览器改用 TCP
  - 'AND,((PROCESS-NAME,curl),(NOT,((DST-GEOIP,CN)))),proxy'
```

更复杂的判断见 [Lua 分流](/docs/guide/lua/)．

## 接管整台电脑

不使用系统代理的程序，需要开启 TUN 才会进入 Calibox：

```yaml
proxy:
  tun:
    inbound: local              # 上面 inbounds 中的名称
    auto-route: true
```

- Linux 和 Windows 上需要管理员权限．图形客户端 Calibox 中只需打开开关．
- 保持 `dns.enable: true`．默认的 Fake-IP 模式让规则能看到域名，而不只是 IP．
- 局域网流量默认不经过 TUN．

Linux 作为路由器时，再加上 `linux.auto-redirect: true` 可以提高速度，见 [tun](/docs/config/tun/)．

## 查看命中了哪条规则

在 [WebAPI](/docs/other/webapi/connections/) 或面板的“连接”页面中，每个连接都会显示命中的规则和使用的出站．

| 现象 | 原因 |
| --- | --- |
| 域名规则不起作用，连接只显示 IP | 应用自己解析了域名．开启 TUN 和 `dns`，或开启 [`sniffer`](/docs/config/sniffer/) |
| 规则写了但从未命中 | 前面有更宽的规则先命中 |
| 修改规则后没有变化 | 已有连接保持原来的出站，重新打开应用 |
| 国内网站打开慢 | DNS 服务器返回了国外的地址，`ns` 改用国内的 DNS |

全部规则类型见 [route](/docs/config/route/)．
