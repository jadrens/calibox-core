---
title: 服务端面板
sidebar_position: 1.5
description: 在服务器上运行的网页面板，用来改配置、管理用户、查看流量和重启内核．
---

# 服务端面板

`calibox-panel` 是装在服务器上的网页面板．它独立于内核运行，内核停止或无法启动时仍可使用．Linux 安装包自带这个程序，默认不启动．

## 启用

```sh
sudo calibox-panel setup                    # 只允许服务器本机访问
sudo calibox-panel setup -l 0.0.0.0:19191   # 允许所有机器访问，使用 HTTPS
```

该命令生成密码并显示一次，然后启动面板和内核，并设为开机启动．`/etc/calibox/config.yaml` 不存在时，会创建一份只在本机监听的初始配置；已有配置不会改动．

- **只允许本机访问时**，在自己的电脑上运行 `ssh -L 19191:127.0.0.1:19191 <服务器>`，再打开 `http://127.0.0.1:19191`．
- **允许所有机器访问时**，面板自己生成证书，浏览器首次打开会提示不受信任．可以核对命令显示的 SHA-256 指纹，也可以在面板设置中换成自己的证书．防火墙需放行该端口．

忘记密码时，在服务器上运行 `sudo calibox-panel password` 重新生成．

## 功能

| 页面 | 内容 |
| --- | --- |
| 概览 | 启动、停止、重启内核，设置开机启动，查看速率和告警 |
| 入站、用户 | 用表单修改，生成客户端配置、分享链接和二维码 |
| 流量、连接 | 历史流量和当前连接 |
| 日志 | 内核服务的日志，包括无法启动的原因 |
| 配置 | 直接编辑 YAML |
| 面板设置 | 面板的地址、端口、证书和密码 |

流量和连接来自内核的 [Web API](/docs/other/webapi/)，需要在配置中开启 [`api`](/docs/config/api/)．内核的 `api.secret` 不会发给浏览器．

## 保存配置

保存前会显示差异，并用 `calibox-core --check` 检查．原文件另存为 `config.yaml.bak`．

选择立即重启时，客户端会短暂断开．如果内核用新配置无法启动，例如端口被占用，面板会恢复原来的文件并重新启动内核．

## 面板的配置文件

```yaml
# /etc/calibox/panel.yaml
listen: 127.0.0.1:19191
password: $argon2id$...                 # 密码的哈希，用 calibox-panel password 修改
# cert: /etc/ssl/panel.crt              # 证书和私钥．默认：监听本机以外的地址时自动生成
# key: /etc/ssl/panel.key
core: /usr/bin/calibox-core
config: /etc/calibox/config.yaml
service: calibox-core.service
```

手动修改后，运行 `sudo systemctl restart calibox-panel`．

## 安全

- 面板以 root 运行，登录后可以修改内核的全部配置，请妥善保管密码．
- 监听本机以外的地址时始终使用 HTTPS．
- 同一来源 5 分钟内最多尝试登录 10 次．登录状态保持 7 天，重启面板或修改密码后失效．
- 放在反向代理后面时，需要传递原来的 `Host` 请求头，并支持 WebSocket．
