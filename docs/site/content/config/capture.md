---
title: capture / 抓包
sidebar_position: 13
---

# capture / 抓包

```yaml
capture:
  enable: true            # 记录 HTTP 和已解密的 HTTPS 流量．默认：false
  # persist: true         # 保存到 capture.db．false：仅在内存中．默认：true
  # max-entries: 500      # 保留的记录数，1-10000．默认：500
  # max-body-size: 65536  # 每个正文保留的字节数，0-4194304．0：不保存正文．默认：65536
```

记录 HTTP 流量，以及经 [`mitm`](/docs/config/mitm/) 解密的 HTTPS 流量．`capture` 和 `mitm` 都关闭时没有额外开销．

**`enable`**: `boolean`

是否启用抓包．默认为 `false`．运行时可以通过 `PATCH /capture/status` 开关．

**`persist`**: `boolean`

是否将抓包记录保存到 `<data-dir>/capture.db`．默认为 `true`．设为 `false` 时不使用已有的文件，记录仅保存在内存中，直到 calibox 退出．

**`max-entries`**: `integer`

内存和 `capture.db` 中最多保留的记录数，超出时先丢弃最旧的记录．默认为 `500`，取值范围为 `1–10000`．

**`max-body-size`**: `integer`

每个正文最多保存的字节数．默认为 `65536`（64 KiB），取值范围为 `0–4194304`（4 MiB）．设为 `0` 时不保存正文．

## 存储与订阅

- SQLite 异步写入，队列容量为 `4096`，每批写入 `256` 条．
- 单个 WebSocket 或流会话最多保留 `2048` 帧．
- 用[抓包接口](/docs/other/webapi/capture/)读取记录．
