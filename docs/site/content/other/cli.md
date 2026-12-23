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
