---
title: capture / 抓包
sidebar_position: 13
---

# capture / 抓包

```yaml
capture:
  enable: false
  max-entries: 500
  max-body-size: 65536
```

HTTP / MITM HTTPS 报文环形抓包缓冲配置。与 `mitm` 同时关闭时 TCP 保持零拷贝直通。

**`enable`**: `bool`

默认 `false`。抓包总开关，支持经 `PATCH /capture/status` 动态开关。

**`max-entries`**: `usize`

默认 `500`。范围 `1..=10000`，内存环形缓存与持久化库保留的最大会话条数。

**`max-body-size`**: `usize`

默认 `65536`（64 KiB）。范围 `0..=4194304`（4 MiB），`0` 表示不保存正文。

## 存储与订阅

- 异步 SQLite 写队列容量 `4096`、批大小 `256`。
- 单个 WebSocket / 流会话最多保留 `2048` 帧。
- 相关接口（`/capture/status`、`/capture/requests`、`/capture/ws`）见 [WebAPI](/docs/other/webapi/)。
