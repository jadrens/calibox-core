---
title: 选择方案
sidebar_position: 1
description: 按线路和用途选择协议，以及动手之前要准备的东西．
---

# 选择方案

不确定选什么时，用 [DirTLS 加自己的域名](/docs/guide/dirtls/)．它适合大多数线路，新连接只比直连多几毫秒，也不会对 HTTPS 流量重复加密．

| 你的情况 | 推荐 | 教程 |
| --- | --- | --- |
| 日常使用，线路丢包不高 | VLESS + REALITY + DirTLS，自己的域名和证书 | [部署 DirTLS](/docs/guide/dirtls/) |
| 直接连接落地服务器很慢，或需要固定的出口 IP | 中转加落地 | [中转与落地](/docs/guide/relay/) |
| 不希望网站从 TCP 与 TLS 的延迟差看出代理 | LFP + REALITY，丢包高时改用 LFP + QUIC 伪装 | [LFP](/docs/guide/lfp/) |
| 丢包高，看重速度和稳定 | ADTP 的 FEC 模式，或 tsubasa | [高丢包线路](/docs/guide/lossy/) |
| 访问家里或公司的设备 | Tailscale | [用 Tailscale 组网](/docs/guide/tailscale/) |

选好节点之后，再决定哪些流量走代理：

- [分流](/docs/guide/routing/)：国内直连、广告拦截、按应用和按用户选择出口．
- [Lua 分流](/docs/guide/lua/)：规则写不出来的条件，用脚本判断．

## 几种方案的差别

| | DirTLS | LFP + REALITY | ADTP（FEC） | tsubasa |
| --- | --- | --- | --- | --- |
| 外层 | TCP，外观为 TLS 1.3 | TCP，外观为 TLS 1.3 | UDP、QUIC 伪装或 Fake-TCP | UDP、QUIC 伪装或 Fake-TCP |
| 丢包时 | TCP 重传，速度下降 | 内外两层都会重传，下降更多 | 用修复包补齐，基本不降速 | 用修复包补齐，基本不降速 |
| 网站测得的 TCP 延迟 | 小于 TLS 延迟 | 与 TLS 延迟一致 | 小于 TLS 延迟 | 小于 TLS 延迟 |
| UDP 被限速的网络 | 不受影响 | 不受影响 | 改用 `adtp-ftcp` | 改用 `faketcp` |
| 商业用途 | 可以 | 可以 | 可以 | **不可以** |

两端都要使用 Calibox．只有一端是 Calibox 时，用 REALITY + Vision，它与 Xray 互通，写法见 [VLESS 出站](/docs/config/outbounds/vless/)．

## 准备

1. 一台有公网 IP 的 Linux 服务器．
2. 两端都安装 Calibox．从 [Releases](https://github.com/jadrens/calibox-core/releases) 下载，服务端推荐 `.deb` 或 `.rpm`，它们自带 systemd 服务：

   ```sh
   sudo apt install ./calibox-core-*-linux-x86_64.deb   # Debian / Ubuntu
   sudo dnf install ./calibox-core-*-linux-x86_64.rpm   # Fedora / RHEL
   ```

3. 两端使用同一个版本．使用 ADTP 时必须如此，否则无法连接．
4. 让两端的时钟保持准确．相差超过一分钟时，REALITY 和 DirTLS 的客户端会被当成陌生人．

客户端也可以使用图形界面 [Calibox](https://github.com/jadrens/calibox)，把教程中的客户端配置作为配置文件导入．

## 检查和启动

所有教程都用同样的方法启动服务端．把配置保存为 `/etc/calibox/config.yaml`，然后：

```sh
sudo calibox-core --check -c /etc/calibox/config.yaml   # 只检查配置
sudo systemctl enable --now calibox-core                # 启动，并在开机时自动启动
sudo journalctl -u calibox-core -f                      # 查看日志
```

修改配置后，用 `sudo systemctl reload calibox-core` 重新加载．新配置有错误时会继续使用旧配置．

也可以用 [calibox-panel](https://github.com/jadrens/calibox-panel) 在网页里安装和管理内核．它是独立的项目，自己下载内核，因此不要同时安装这里的安装包．

客户端启动后，先用命令行测试：

```sh
calibox-core -c config.yaml
curl -x http://127.0.0.1:17897 https://www.cloudflare.com/cdn-cgi/trace
```

输出中的 `ip` 应当是服务器的地址．

教程中的客户端只在 `127.0.0.1:17897` 开放代理端口，需要把浏览器或系统的代理设为该地址．要接管整台电脑的流量，开启 [TUN](/docs/guide/routing/#jie-guan-zheng-tai-dian-nao)．

> 注意：不要把密钥、UUID 和口令发到公开的地方，包括截图和日志．
