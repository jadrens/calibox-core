---
title: 系统与更新接口
sidebar_label: 系统与更新
sidebar_position: 3.1
description: 版本、告警、重启、网络变更、更新和面板文件．
tag: API
---

# 系统与更新接口

Clash API 没有 `/warnings` 和 `/network/changed`．

## `GET /`

返回固定的内容，客户端用它识别接口．

```json
{ "hello": "clash" }
```

## `GET /version`

```json
{ "version": "calibox-core 0.1.0", "premium": false, "meta": true }
```

`premium` 和 `meta` 是给 Clash 客户端的固定值．

## `GET /warnings`

列出因核心缺少权限而关闭或改变的功能，见 [`on-unprivileged`](/docs/config/config/#config-on-unprivileged)．`tcp_cc.not_loaded` 表示未能加载 [eBPF 拥塞控制](/docs/config/outbounds/direct/#tcp-congestion)，原因见 `message`．

```json
{
  "warnings": [
    {
      "code": "priv.port.remap",
      "severity": "warning",
      "feature": "privileged-port",
      "target": "inbound:web",
      "required-caps": ["CAP_NET_BIND_SERVICE"],
      "action": "remap",
      "from": "127.0.0.1:443",
      "to": "127.0.0.1:28443",
      "message": "inbound 'web' remapped from privileged port 127.0.0.1:443 to 127.0.0.1:28443"
    }
  ],
  "capabilities": {
    "net-bind-service": false,
    "net-admin": false,
    "net-raw": false,
    "bpf": false,
    "tun-device": true,
    "linux-kernel-ebpf": true,
    "linux-tcp-cc": true,
    "linux-ftcp-tun": true,
    "icmp-dgram": true,
    "inherited-tun-fd": false
  }
}
```

| 字段 | 说明 |
| --- | --- |
| `code` | 告警的固定标识 |
| `severity` | 始终为 `warning` |
| `feature`、`target` | 相关的功能，以及涉及的入站或节点 |
| `required-caps` | 可以解决问题的 Linux 能力 |
| `action` | 核心采取的处理 |
| `from`、`to` | 处理前后的值．仅在有替换时返回 |
| `capabilities` | 核心在本机具备的能力 |

## `POST /restart`

检查配置文件并重启核心．请求体为空．

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/restart
```

| 状态码 | 含义 |
| --- | --- |
| `204` | 应答后随即开始重启 |
| `400` | 配置无效，或请求体不为空．核心继续运行 |

所有连接和数据流都会断开．进程会替换自身，进程 ID 不变．在 Windows 上，或 TUN 设备由宿主系统提供时，核心只重载配置．没有[保存](/docs/other/webapi/configs/#get-configs-overrides)的运行时修改会丢失．

## `POST /network/changed`

通知核心设备的网络已变化，例如从 Wi-Fi 切换到移动数据．核心会清空 DNS 缓存，重新连接 DNS 服务器，并丢弃连接池中的连接、UDP 会话和 ICMP 会话．已有的 TCP 连接保持不变．请求体为空，返回 `204`．

## `POST /upgrade`

下载新的核心，检查后替换程序文件．更新源在 [`config.updates`](/docs/config/config/#config-updates) 中设置．请求体为空．

| 状态码 | 含义 |
| --- | --- |
| `204` | 已更新，或已是最新 |
| `400` | 请求体不为空 |
| `500` | 下载或检查失败．旧文件保持不变 |
| `501` | 没有设置更新源，或 TUN 设备由宿主系统提供 |

新文件必须适用于当前平台，并能接受当前配置．文件有变化时，核心会像 `POST /restart` 一样重启．

## `POST /upgrade/geo`

下载已设置更新源的 `geoip.dat`、`geosite.dat` 和 `ASN.mmdb`，并载入规则．至少要设置其中一个更新源．连接保持不变．新文件无法载入时，恢复旧文件．状态码与 `POST /upgrade` 相同．

## `POST /upgrade/ui`

下载 ZIP 格式的面板，替换面板目录．状态码与 `POST /upgrade` 相同．

## `GET /ui`

以 `308` 重定向到 `/ui/`．`/ui` 下的路径不需要密钥．目录为 [`ui`](/docs/config/api/) 设置的目录．没有设置时，如果 `data-dir` 下有 `ui` 目录，或设置了面板的更新源，则使用该目录．否则没有这些路径．

## `GET /ui/`

返回面板的 `index.html`．

## `GET /ui/{*path}`

返回面板的文件．没有扩展名的路径不存在时返回 `index.html`，使面板内的链接可以直接打开．

| 状态码 | 含义 |
| --- | --- |
| `200` | 文件内容 |
| `400` | 路径包含 `..` |
| `404` | 文件不存在．响应体为空 |
| `413` | 文件超过 32 MiB |
