---
title: 用 Tailscale 组网
sidebar_label: Tailscale 组网
sidebar_position: 6
description: 从任何地方访问家里或公司的设备，并与代理同时使用．
---

# 用 Tailscale 组网

[Tailscale](https://tailscale.com) 让你的设备组成一个私有网络，不需要公网 IP，也不需要在路由器上开端口．Calibox 可以直接加入这个网络，不必再安装 Tailscale 客户端．手机上只能同时运行一个 VPN，这样可以同时使用代理和 Tailscale．

Calibox 只能主动访问其他设备，不能被其他设备访问．所以：

- **要访问的设备**（家里的 NAS、公司的电脑）安装官方的 Tailscale 客户端．
- **你随身的电脑和手机**使用 Calibox．

## 1. 准备要访问的设备

在 NAS 或家里的服务器上安装 [Tailscale](https://tailscale.com/download) 并登录．

想访问同一个局域网中没有安装 Tailscale 的设备，例如打印机和路由器，让它提供子网路由，网段换成你家的：

```sh
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-tailscale.conf
sudo sysctl -p /etc/sysctl.d/99-tailscale.conf
sudo tailscale up --advertise-routes=192.168.1.0/24
```

然后在 Tailscale 管理后台的 Machines 页面批准这条路由．

## 2. 配置 Calibox

在管理后台的 Settings → Keys 创建一个 auth key，填入配置：

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: tailnet
    type: tailscale
    auth-key: '<auth key>'
    hostname: my-laptop                    # 在后台中显示的名称

route:
  - DOMAIN-SUFFIX,ts.net,tailnet           # 设备名称，如 nas.example.ts.net
  - DST-IP-CIDR,100.64.0.0/10,tailnet      # 设备的 Tailscale 地址
  - DST-IP-CIDR,192.168.1.0/24,tailnet     # 上一步的子网路由
  - MATCH,DIRECT
```

- 不写 `auth-key` 时，首次使用会在日志中显示一个网址，打开后登录．
- 登录信息保存在 `data-dir` 下的 `tailscale/tailnet`．不要把这个目录复制到另一台设备上．
- 你当前所在的局域网也是 `192.168.1.0/24` 时，第三条规则会让你无法访问身边的设备．最好把家里的网段改成不常见的，例如 `192.168.77.0/24`．

## 3. 测试

```sh
curl -x socks5h://127.0.0.1:17897 http://nas.example.ts.net:5000/
```

首次连接需要几秒钟来登录．SSH 和远程桌面等不使用代理设置的程序，需要开启 [TUN](/docs/guide/routing/#jie-guan-zheng-tai-dian-nao)．

## 与代理一起使用

把 Tailscale 的规则放在代理的规则之前：

```yaml
route:
  - DOMAIN-SUFFIX,ts.net,tailnet
  - DST-IP-CIDR,100.64.0.0/10,tailnet,no-resolve
  - DST-IP-CIDR,192.168.77.0/24,tailnet,no-resolve
  - DST-GEOIP,LAN,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - DST-GEOIP,CN,DIRECT
  - MATCH,my-server
```

`DST-GEOIP,LAN` 包含所有内网地址，因此必须排在 Tailscale 的规则之后．

## 通过家里上网

在家里的设备上运行 `sudo tailscale set --advertise-exit-node`，在后台批准，再给出站加上 `exit-node`：

```yaml
outbounds:
  - name: home
    type: tailscale
    auth-key: '<auth key>'
    exit-node: nas            # 设备名称
```

之后把需要的流量发给 `home`，网站看到的就是家里的 IP．

## 使用 Headscale

自己运行控制服务器时，填写它的地址，密钥用 `headscale preauthkeys create` 创建：

```yaml
outbounds:
  - name: tailnet
    type: tailscale
    control-url: https://headscale.example.com
    auth-key: '<auth key>'
```

## 网络不通

- 两台设备无法直连时，流量经过 Tailscale 的中继，速度较慢，但可以使用．
- 控制服务器连不上时，给出站加上 `dialer-proxy: my-server`，通过代理登录．此后所有流量都经过中继，不会直连．
- 能使用这个 Calibox 的人都能访问你的设备．与他人共用时，在 Tailscale 后台设置访问规则．

全部参数见 [Tailscale 出站](/docs/config/outbounds/tailscale/)．
