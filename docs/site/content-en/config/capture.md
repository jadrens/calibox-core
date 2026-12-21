---
title: capture
sidebar_position: 13
---

# capture

```yaml
capture:
  enable: false
  max-entries: 500
  max-body-size: 65536
```

Ring-buffer HTTP / MITM HTTPS traffic capture settings. Zero overhead when disabled together with `mitm`.

**`enable`**: `bool`

Default `false`. Toggleable at runtime via `PATCH /capture/status`.

**`max-entries`**: `usize`

Default `500` (range `1..=10000`). Max retained exchanges in memory and SQLite.

**`max-body-size`**: `usize`

Default `65536` (64 KiB, range `0..=4 MiB`; `0` omits bodies).

## Storage & Streaming

- Async SQLite writer queue capacity `4096`, batch size `256`.
- Max `2048` frames retained per WebSocket/stream exchange.
- Endpoints (`/capture/status`, `/capture/requests`, `/capture/ws`) are documented in [WebAPI](/docs/other/webapi/).
