---
title: 命令行
sidebar_position: 1
---

# 命令行

```sh
calibox-core [-c config.yaml] [-d workdir] [-ext-ctl addr] [--check] [--service] [--service-name name]
calibox-core convert [options] [input]
calibox-core add-nodes [options] <config> [links]
calibox-core keygen [sudoku|reality|wireguard] [options]
```

不带选项时，`calibox-core` 在前台运行，读取当前目录下的 `config.yaml`．`convert` 见[转换配置](#zhuan-huan-pei-zhi)，`add-nodes` 见[添加节点](#tian-jia-jie-dian)，`keygen` 见[生成密钥](#sheng-cheng-mi-yao)．

## 选项

| 选项 | 说明 |
| --- | --- |
| `-c`、`-f`、`--config <path>` | 配置文件路径．默认为 `config.yaml`． |
| `-d <dir>` | 工作目录，必须已存在． |
| `-ext-ctl <addr>` | [WebAPI](/docs/other/webapi/) 的监听地址． |
| `-t`、`--check` | 校验配置后退出． |
| `--service` | 以 Windows Service（SCM）模式运行（仅 Windows）． |
| `--service-name <name>` | `--service` 模式下的服务名，默认为 `calibox-core`． |
| `-v`、`-V`、`--version` | 输出版本号后退出． |
| `-h`、`--help` | 输出用法后退出． |

选项和值要分开写．不支持 `--config=config.yaml`，也不支持合并短选项．

| 退出码 | 含义 |
| --- | --- |
| `0` | 正常退出，`--check` 通过，或 `convert` 成功 |
| `1` | 任何错误，例如选项未知、配置无效或启动失败 |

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
Error: invalid YAML configuration at line 2, column 9: config.mode: unknown variant `glob`, expected one of `rule`, `global`, `direct`
```

校验也会检查配置所需的权限，因此请使用与服务相同的用户和能力运行．缺少权限时的结果取决于 [`on-unprivileged`](/docs/config/config/#config-on-unprivileged)：设为 `error` 时校验失败，设为其他处理方式时输出告警，退出码仍为 `0`：

```text
Warnings (1 privilege degradation(s)):
  [WARN priv.port.remap] inbound:web: inbound 'web' remapped from privileged port 127.0.0.1:443 to 127.0.0.1:28443
```

> 注意：`--check` 不会监听端口，因此端口被占用的问题要到启动时才会报错．

## 转换配置

```sh
calibox-core convert -o config.yaml profile.json
```

转换 Clash（Mihomo）、Xray 或 sing-box 配置，或每行一个的[分享链接](#tian-jia-jie-dian)，自动识别格式．输入为一个文件，省略或写 `-` 时读取标准输入．结果通过校验后才会写出．已有的输出文件会被替换，仅所有者可读．

| 选项 | 说明 |
| --- | --- |
| `--in-place` | 只把 calibox-core 配置更新到当前版本，见下文．不能与其他选项同用． |
| `-o`、`--output <path>` | 写入文件，而不是标准输出． |
| `--from <format>` | `auto`、`clash`、`xray`、`sing-box` 或 `calibox`．默认为 `auto`，即自动识别． |
| `--work-dir <dir>` | 查找 `RULE-SET` 和 `LUA` 文件的目录．不指定时会略过这些规则． |
| `--vpn` | 用于 Android VPN 下的免 Root 运行：不使用 `1024` 以下端口和 TPROXY． |
| `--no-defaults` | 不补全缺少的控制器、DNS 服务器和分组． |
| `--no-ipv6` | 关闭 DNS 的 IPv6． |
| `-h`、`--help` | 输出用法后退出． |

要把自己的 calibox-core 配置更新到当前[版本](/docs/config/overview/)，使用 `--in-place`：

```sh
calibox-core convert --in-place config.yaml
```

它只改格式，其他内容、注释和文件权限不变，原文件另存为 `config.yaml.v1`．结果未通过校验，或该副本已存在时，不改动文件．不带 `--in-place` 时，calibox-core 配置会当作订阅处理，去除下表中的本机文件与目录项．

转换时部分内容会有变化：

| 输入 | 结果 |
| --- | --- |
| VMess、Trojan 节点，gRPC 传输，以及核心不支持的其他内容 | 略过 |
| 有多个 `peers` 的 WireGuard 节点、AmneziaWG | 略过 |
| 非内置外部插件节点（`tcp-plug-sip003` 及除内置 `obfs`、`v2ray-plugin` 外的 `plugin`） | 略过，并同步移除空分组与失效规则引用 |
| Xray 和 sing-box 配置中未启用 Vision 的 REALITY | 略过 |
| 前置代理被略过的节点 | 同样略过，不会改为直连 |
| 本机文件与目录项（`ca-file`、`cert-file`、`key-file`、`client-ca-file`、`client-cert-file`、`client-key-file`、`certificate_path`、DNS `?ca-file=`、非 `built-in` 的 `ebpf-object`、`config.data-dir`、原生 `config.updates`、Clash 非 HTTPS `geox-url`、`api.ui`、`mitm`、`capture`、`dns.cache.database`、`dns.hosts.use-system`、Tailscale `state-dir`、HY2 `masque`、REALITY 本机套接字目标与回落，以及原生输入中的 `RULE-SET` / `LUA` / `SUB-RULE`） | 去除 |
| TUN 设置 | 不转换 |

内联 PEM 证书与私钥（`ca`、`client-cert`、`client-key`、`certs[].cert` / `key`、`ws-plug-v2ray` 中的内联 PEM）、WireGuard 与 REALITY 的内联 `private-key` / `public-key`、`dns.hosts.entries` 内联映射以及 `ebpf-object: built-in` 均保留不变．直接使用 `-c` 运行或 `--check` 校验本地配置文件不会执行上述转换清理；不含上述条目的原生 YAML 通过 `convert` 更新版本时仍原样保留注释．

略过或去除的内容在 stderr 中以 `warning:` 行列出．没有剩下任何支持的节点时，不会写出结果，退出码为 `1`．

## 添加节点

```sh
calibox-core add-nodes config.yaml links.txt
```

把分享链接中的节点加入 calibox-core 或 Clash 配置．链接每行一个，省略第二个文件或写 `-` 时读取标准输入．支持 `vless://`、`hysteria2://`、`hy2://`、`tuic://`、`anytls://`、`ss://`、`naive+https://`、`naive+quic://`、`sudoku://`、`tsubasa://` 和 `wireguard://`．

节点会加到最后一条规则所指的 `select` 组末尾；该规则指向的不是 `select` 组时，加到第一个 `select` 组．组的默认选择不变．重名的节点会加上编号，例如 `edge 2`．

> 注意：文件会整个重写，**其中的注释会丢失**．各项的顺序和值不变．旧版本的 calibox-core 配置会同时更新到当前[版本](/docs/config/overview/)．Xray 和 sing-box 配置会变为 Clash 配置．

| 选项 | 说明 |
| --- | --- |
| `-o`、`--output <path>` | 写入另一个文件，原配置不变． |
| `--json` | 以 JSON 格式输出节点名、所在组和告警． |
| `-h`、`--help` | 输出用法后退出． |

无法使用的链接会略过，并在 stderr 中以 `warning:` 行列出．没有可用的节点，或节点未通过校验时，不改动文件，退出码为 `1`．

## 生成密钥

```sh
calibox-core keygen sudoku
calibox-core keygen sudoku --private-key - < user.key
```

生成 [Sudoku](/docs/protocols/sudoku/) 服务端密钥对与用户凭据（`private-key`、`public-key`、`credential` 和 `uid`），或为 `reality`、`wireguard` 生成 X25519 密钥对．省略协议名时默认为 `sudoku`．

| 选项 | 说明 |
| --- | --- |
| `--private-key <key>` | 从已有私钥导出公钥和用户凭据；写 `-` 时从标准输入读取． |
| `--json` | 以 JSON 格式输出． |
| `-h`、`--help` | 输出用法后退出． |

## 信号

| 信号 | 作用 |
| --- | --- |
| `SIGHUP` | 重新加载配置文件（仅 Unix）．新配置无效时记录错误，继续使用当前配置．TUN 设备由宿主系统提供时忽略此信号． |
| `PARAMCHANGE` | Windows Service 模式下重新加载配置文件（`sc.exe control calibox-core paramchange`）． |
| `SIGTERM`、`SIGINT`（`Ctrl+C`） | 退出．在 Windows 上同时响应 `Ctrl+Break`、关闭控制台、注销和关机事件． |

```sh
kill -HUP "$(pidof calibox-core)"
```

## 环境变量

| 变量 | 说明 |
| --- | --- |
| `RUST_LOG` | 终端日志的过滤规则，例如 `debug` 或 `info,calibox=debug`．设置后代替 [`config.log-level`](/docs/config/config/)．不影响 [`GET /logs`](/docs/other/webapi/streams/#get-logs)． |
| `CALIBOX_TUN_FD` | 已打开的 TUN 设备的文件描述符．设置后代替 [`file-descriptor`](/docs/config/tun/)，需要有 `proxy.tun`． |

以服务方式运行时，参考 [systemd 服务模板](/docs/other/architecture/#systemd-fu-wu-mu-ban)．
