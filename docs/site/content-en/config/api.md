---
title: api
sidebar_position: 6
---

# api

```yaml
api:
  enable: true                 # Turn the API on. Default: false
  # listen: '127.0.0.1:19090'  # Listen address. Default: 127.0.0.1:19090
  secret: '<api-secret>'       # Token for requests. Only optional on loopback addresses. Default: none
  # ui: ./ui-web               # Directory of the web dashboard. Default: <data-dir>/ui
  # redact-logs: true          # Hide passwords and keys in log streams. Default: true
```

The Clash-compatible REST and WebSocket API. It also serves the web dashboard. See [WebAPI](/docs/other/webapi/) for the endpoints.

**`enable`**: `boolean`

Whether to enable the HTTP and WebSocket controller. Default value is `false`.

**`listen`**: `IP:port`

The address the controller listens on. Default value is `127.0.0.1:19090`. The port must not be used by an inbound or `dns.listen`.

**`secret`**: `string`

The Bearer token used to authenticate requests. WebSocket endpoints also accept `?token=`. Required unless `listen` is a loopback address. Without it, only requests whose `Host` and `Origin` are loopback addresses are accepted, so that other websites cannot use the API.

**`ui`**: `string`

The directory of the web dashboard, served at `/ui/` without authentication. Default value is `<data-dir>/ui`, which is used if it exists or [`config.updates.ui`](/docs/config/config/#config-updates) is set. Relative paths are resolved from the directory of the YAML file.

**`redact-logs`**: `boolean`

Whether to redact passwords, private keys and secrets in log streams. Default value is `true`.
