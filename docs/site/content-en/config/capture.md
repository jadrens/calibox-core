---
title: capture
sidebar_position: 13
---

# capture

```yaml
capture:
  enable: false
  persist: true
  max-entries: 500
  max-body-size: 65536
```

Records HTTP traffic, and HTTPS traffic decrypted by MITM, in a ring buffer. It adds no overhead when both capture and `mitm` are disabled.

**`enable`**: `boolean`

Whether to enable traffic capture. Default value is `false`. It can be changed at runtime with `PATCH /capture/status`.

**`persist`**: `boolean`

Whether to save records to `<data-dir>/capture.db`. Default value is `true`. When set to `false`, an existing file is not used, and records are kept in memory until calibox exits.

**`max-entries`**: `integer`

The maximum number of exchanges kept in memory and in SQLite. Default value is `500`. The valid range is `1–10000`.

**`max-body-size`**: `integer`

The maximum body size to record, in bytes. Default value is `65536` (64 KiB). The valid range is `0 to 4 MiB`. When set to `0`, bodies are not recorded.

## Storage & Streaming

- SQLite writes are asynchronous. The queue holds `4096` items and each batch writes up to `256`.
- Each WebSocket or stream exchange keeps at most `2048` frames.
- Records are read through the [capture API](/docs/other/webapi/capture/).
