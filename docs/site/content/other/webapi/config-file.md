---
title: 配置文件接口
sidebar_label: 配置文件
sidebar_position: 3.025
description: 读取、校验并原子写回启动时的 YAML 配置文件．
tag: API
---

# 配置文件接口

直接读取、检查和替换启动时的 YAML 配置文件，供服务端面板使用．

配置文件包含服务端的全部凭据，因此本页所有接口默认关闭．必须在 [`api`](/docs/config/api/) 中同时设置非空的 `secret` 和 `manage: true`，否则返回 `403`．核心不会把配置文件原文写入日志．

## `GET /config/file`

读取磁盘上当前的启动配置文件．如果启动路径是符号链接，跟随链接读取目标文件．

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/config/file
```

```json
{
  "content": "version: 2\napi:\n  enable: true\n...",
  "revision": "3b5e9a2c4f8d...",
  "writable": true
}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `content` | string | 文件当前的 UTF-8 文本 |
| `revision` | string | 文件字节内容的 SHA-256 小写十六进制摘要 |
| `writable` | boolean | 核心进程是否有权限写入该文件 |

## `POST /config/file/check`

检查一段 YAML 文本能否作为启动配置文件运行，不修改磁盘和运行状态．检查逻辑与命令行的 `--check` 一致，包括旧版本格式转换和按启动文件目录解析相对路径，同时检查防自锁条件（见下文）．

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"content":"version: 2\n..."}' \
  http://127.0.0.1:19090/config/file/check
```

| 请求体字段 | 类型 | 说明 |
| --- | --- | --- |
| `content` | string | 待检查的完整 YAML 文本 |

| 状态码 | 含义 |
| --- | --- |
| `204` | 检查通过 |
| `400` | 请求体格式错误，或配置无效．`message` 包含脱敏后的失败原因 |
| `403` | 未设置 `api.secret` 或未开启 `api.manage` |

## `PUT /config/file`

检查新配置后替换磁盘上的启动配置文件，并可立即重载．并发写入会按顺序串行执行．

```sh
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"content":"version: 2\n...","revision":"3b5e9a2c4f8d...","apply":true}' \
  http://127.0.0.1:19090/config/file
```

| 请求体字段 | 类型 | 说明 |
| --- | --- | --- |
| `content` | string | 新的完整 YAML 文本 |
| `revision` | string | 上次读取或保存返回的 `revision` |
| `apply` | boolean | 是否立即重载新配置 |

```json
{
  "revision": "91c4e07a12bd..."
}
```

| 状态码 | 含义 |
| --- | --- |
| `200` | 已写入磁盘（`apply: true` 时新配置也已生效），返回新的 `revision` |
| `400` | 请求体格式错误、未通过 `--check` 校验，或触发防自锁保护．文件和运行状态保持不变 |
| `403` | 未设置 `api.secret` 或未开启 `api.manage` |
| `409` | 磁盘上的文件已被其他进程修改，当前摘要与 `revision` 不一致 |
| `500` | 写文件失败，或重载启动监听失败（此时已自动恢复旧配置文件和原监听） |

**写入与重载细节**

- **防自锁保护**：拒绝把 `api.enable` 设为 `false`、把 `api.manage` 设为 `false` 或移除 `api.secret` 的配置，避免面板误操作把自己锁在外面．需要关闭这些选项时，直接修改服务器磁盘上的文件．
- **备份与权限**：写入前将原内容保存为 `<file>.bak`，权限与原文件一致．通过同目录下的私有临时文件原子替换目标文件，保留原文件的权限与属主；若目录不可写或文件为单文件挂载，则回退为原地截断写入．启动路径为符号链接时，跟随链接更新目标文件，不破坏符号链接．原文件为私有权限时，新建的临时文件和备份文件全程不会对其他用户可读．
- **热重载与回滚**：`apply: true` 会像 `PUT /configs` 重载启动文件一样[重建监听](/docs/other/webapi/requests/#chong-jian-jian-ting-de-cao-zuo)，断开现有客户端连接．若新配置在绑定端口或启动监听时失败，核心会恢复原监听并把磁盘上的配置文件恢复为修改前的内容，返回 `500` 及脱敏后的原因．
