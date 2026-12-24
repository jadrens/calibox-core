---
title: capture
sidebar_position: 13
---

# capture

```yaml
capture:
  enable: true            # Record HTTP and decrypted HTTPS traffic. Default: false
  # persist: true         # Save records to capture.db. false: memory only. Default: true
  # max-entries: 500      # Number of records to keep, 1-10000. Default: 500
  # max-body-size: 65536  # Bytes to keep of each body, 0-4194304. 0: no bodies. Default: 65536
```

Records HTTP traffic, and HTTPS traffic decrypted by [`mitm`](/docs/config/mitm/). It adds no overhead when both `capture` and `mitm` are disabled.

**`enable`**: `boolean`

Whether to enable traffic capture. Default value is `false`. It can be changed at runtime with `PATCH /capture/status`.

**`persist`**: `boolean`

Whether to save records to `<data-dir>/capture.db`. Default value is `true`. When set to `false`, an existing file is not used, and records are kept in memory until calibox exits.

**`max-entries`**: `integer`

The maximum number of records kept, in memory and in `capture.db`. The oldest ones are dropped first. Default value is `500`. The valid range is `1–10000`.

**`max-body-size`**: `integer`

The maximum body size to record, in bytes. Default value is `65536` (64 KiB). The valid range is `0–4194304` (4 MiB). When set to `0`, bodies are not recorded.

## Storage & Streaming

- SQLite writes are asynchronous. The queue holds `4096` items and each batch writes up to `256`.
- Each WebSocket or stream exchange keeps at most `2048` frames.
- Records are read through the [capture API](/docs/other/webapi/capture/).
