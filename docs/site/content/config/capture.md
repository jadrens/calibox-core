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

抓取 HTTP 报文和经 MITM 解密的 HTTPS 报文，存入环形缓冲．抓包与 `mitm` 都关闭时，TCP 仍走零拷贝直通．

**`enable`**: `boolean`

是否启用抓包．默认为 `false`．运行时可以通过 `PATCH /capture/status` 开关．

**`max-entries`**: `integer`

内存环形缓存和持久化库最多保留的会话条数．默认为 `500`，取值范围为 `1–10000`．

**`max-body-size`**: `integer`

保存报文正文的字节数上限．默认为 `65536`（64 KiB），取值范围为 `0–4194304`（4 MiB）．设为 `0` 时不保存正文．

## 存储与订阅

- SQLite 异步写入，队列容量为 `4096`，每批写入 `256` 条．
- 单个 WebSocket 或流会话最多保留 `2048` 帧．
- 相关接口 `/capture/status`、`/capture/requests` 和 `/capture/ws` 见 [WebAPI](/docs/other/webapi/)．
