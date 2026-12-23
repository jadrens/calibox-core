---
title: 命令行
sidebar_position: 1
---

# 命令行

```sh
calibox-core [-c config.yaml] [-d workdir] [-ext-ctl addr] [--check]
```

不带选项时，`calibox-core` 在前台运行，读取当前目录下的 `config.yaml`．

## 选项

| 选项 | 说明 |
| --- | --- |
| `-c`、`-f`、`--config <path>` | 配置文件路径．默认为 `config.yaml`． |
| `-d <dir>` | 工作目录，必须已存在． |
| `-ext-ctl <addr>` | [WebAPI](/docs/other/webapi/) 的监听地址． |
| `-t`、`--check` | 校验配置后退出． |
| `-v`、`-V`、`--version` | 输出版本号后退出． |
| `-h`、`--help` | 输出用法后退出． |

选项和值要分开写．不支持 `--config=config.yaml`，也不支持合并短选项．

### `-d`

切换工作目录，并覆盖 [`config.data-dir`](/docs/config/config/)．没有指定 `-c` 时，读取该目录下的 `config.yaml`．如果 `-c` 是相对路径，仍以执行命令时所在的目录为准．

### `-ext-ctl`

启用 WebAPI，并覆盖 `api.enable` 和 `api.listen`．格式为 `IP:端口`，也可以只写 `:端口`，此时监听 `127.0.0.1`．不接受主机名和端口 `0`．监听非回环地址时，配置中必须设置 `api.secret`．

重载或重启后，`-d` 和 `-ext-ctl` 仍然有效．

## 示例

```sh
# 指定配置文件
calibox-core -c /etc/calibox/config.yaml

# 配置和数据放在同一目录
calibox-core -d /etc/calibox

# 在 127.0.0.1:19090 启用 WebAPI
calibox-core -c config.yaml -ext-ctl :19090
```

## 校验配置

```sh
calibox-core --check -c config.yaml
```

配置有效时输出 `configuration valid`，退出码为 `0`．否则将错误输出到 stderr，退出码为 `1`：

```text
Error: invalid YAML configuration at line 2, column 41: inbounds[0].listen: invalid socket address syntax
```

> 注意：`--check` 不会监听端口，因此端口被占用的问题要到启动时才会报错．

## 转换配置

```sh
calibox-core convert -o config.yaml profile.json
```

转换 Clash（Mihomo）、Xray 或 sing-box 配置，自动识别格式。输入为文件；省略或写 `-` 时读取标准输入。结果通过校验后才会写出，输出文件仅所有者可读。

| 选项 | 说明 |
| --- | --- |
| `-o`、`--output <path>` | 写入文件，而不是标准输出。 |
| `--from <format>` | `clash`、`xray`、`sing-box` 或 `calibox`。默认自动识别。 |
| `--work-dir <dir>` | 查找 `RULE-SET` 和 `LUA` 文件的目录。不指定时会略过这些规则。 |
| `--vpn` | 用于 Android VPN 下的免 Root 运行：不使用 `1024` 以下端口和 TPROXY。 |
| `--no-defaults` | 不补全缺少的控制器、DNS 服务器和分组。 |
| `--no-ipv6` | 关闭 DNS 的 IPv6。 |

内核不支持的内容会被略过，并在 stderr 中以 `warning:` 行列出，例如 VMess、Trojan、TUIC 节点、gRPC 传输，以及未启用 Vision 的 REALITY。如果节点的前置代理被略过，该节点也会被略过，不会改为直连。自动分组（`url-test`、`urltest`、负载均衡器）会变成 `select` 分组。TUN 设置不会转换。

## 信号

| 信号 | 作用 |
| --- | --- |
| `SIGHUP` | 重新加载配置文件（仅 Unix）．新配置无效时记录错误，继续使用当前配置． |
| `SIGTERM`、`SIGINT`（`Ctrl+C`） | 退出． |

```sh
kill -HUP "$(pidof calibox-core)"
```

## 环境变量

**`RUST_LOG`**

终端日志的过滤规则，例如 `debug` 或 `info,calibox=debug`．设置后覆盖 [`config.log-level`](/docs/config/config/)．

以服务方式运行时，参考 [systemd 服务模板](/docs/other/architecture/#systemd-fu-wu-mu-ban)．
