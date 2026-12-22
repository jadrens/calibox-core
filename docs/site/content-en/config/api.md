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

The Clash-compatible REST and WebSocket API. It also serves the web dashboard. See [WebAPI](/docs/other/webapi/) for the endpoints.

**`enable`**: `boolean`

Whether to enable the HTTP and WebSocket controller. Default value is `false`.

**`listen`**: `IP:port`

The address the controller listens on. Default value is `127.0.0.1:19090`. A non-loopback address requires a non-empty `secret`.

**`secret`**: `string`

The Bearer token used to authenticate requests. WebSocket endpoints also accept `?token=`. Optional on loopback addresses, required on all others.

**`ui`**: `string`

The directory of the static dashboard, served at `/ui/` without authentication. Relative paths are resolved from the directory of the YAML file. Optional.

**`redact-logs`**: `boolean`

Whether to redact passwords, private keys and secrets in log streams. Default value is `true`.
