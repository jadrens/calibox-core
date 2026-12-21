---
title: api
sidebar_position: 6
---

# api

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<api-secret>'
  ui: ./ui-web
  redact-logs: true
```

Clash-compatible REST/WebSocket control plane and static panel host. See [WebAPI](/docs/other/webapi/) for all endpoints.

**`enable`**: `bool`

Default `false`. Enables the HTTP/WebSocket controller.

**`listen`**: `SocketAddr`

Default `127.0.0.1:19090`. Non-loopback addresses require a non-empty `secret`.

**`secret`**: `string`

Optional (required on non-loopback). Bearer token (WebSocket endpoints also accept `?token=`).

**`ui`**: `string`

Optional. Static dashboard directory mounted at `/ui/` (unauthenticated, relative to YAML directory).

**`redact-logs`**: `bool`

Default `true`. Redact passwords, private keys, and secrets from log streams.
