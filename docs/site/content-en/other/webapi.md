---
title: WebAPI
sidebar_position: 2
---

# WebAPI

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<api-secret>'   # required on non-loopback
  ui: ./ui               # optional, mounted at /ui/
  redact-logs: true
```

Clash-compatible HTTP / WebSocket control plane powered by `axum` (`calibox-webapi`).

**`enable`**: `bool`

Default `false`. Enables the HTTP/WS controller.

**`listen`**: `SocketAddr`

Default `127.0.0.1:19090`. Non-loopback binding requires a non-empty `secret`.

**`secret`**: `string`

Optional (required on non-loopback). Bearer token (WS also accepts `?token=`).

**`ui`**: `string`

Optional static dashboard directory mounted at `/ui/` (unauthenticated).

**`redact-logs`**: `bool`

Default `true`. Redacts credentials and private keys from log streams.

## Auth & Errors

- Non-empty `secret`: REST checks `Authorization: Bearer <token>` in constant time; WS also accepts `?token=`. `/ui/*` static assets bypass auth.
- Empty `secret`: loopback-only checks on `Host`, `Origin`, and `Sec-Fetch-Site`.
- Responses redact upstream DNS URLs to scheme, host, and explicit port.
- Error codes: `Invalid`/`InvalidDialer` → `400`, `NotFound` → `404`, `Timeout` → `504`, `Unsupported` → `501`, `Internal` → `500`.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | `{"hello":"clash"}` |
| `GET` | `/version` | `{"version":"calibox-core <pkg>","premium":false,"meta":true}` |
| `GET` | `/warnings` | Structured privilege-degradation `warnings` and detected `capabilities` |
| `GET` / `PATCH` / `PUT` | `/configs` | Read redacted config (incl. `on-unprivileged`, `warnings-count`) / patch runtime keys / reload YAML |
| `GET` / `DELETE` | `/configs/overrides` | List or clear `config.db` overrides (`DELETE /configs/overrides/{key}`) |
| `GET` / `PUT` | `/proxies`, `/proxies/{name}` | Inspect nodes/groups or switch `select` member |
| `GET` | `/proxies/{name}/delay`, `/group/{name}/delay` | Latency test (`url` required, `timeout` default `5000`) |
| `GET` / `PUT` / `DELETE` | `/dialers`, `/dialers/{name}` | Inspect, override, or reset `dialer-proxy` selection |
| `GET` | `/rules`, `/users` | Compiled rules and user quota snapshots |
| `GET` / `DELETE` | `/stats`, `/connections`, `/connections/{id}` | Cumulative stats and active connection control |
| `GET` | `/traffic`, `/logs`, `/memory` | NDJSON / WS streams (`interval` `100–60000 ms`) |
| `GET` / `POST` | `/dns/query`, `/cache/dns/flush`, `/cache/fakeip/flush` | DNS debug and cache flushes |
| `POST` | `/restart`, `/network/changed`, `/upgrade{,/geo,/ui}` | Lifecycle and online update triggers |
| `GET`/`POST`/`PATCH`/`DELETE` | `/route/slots`, `/route/rules`, `/route/rules/{id}` | Dynamic rules (`route.db`) |
| `GET` / `POST` / `PUT` / `PATCH` / `DELETE` | `/mitm/*`, `/capture/*`, `/ui/*` | MITM CA/hosts/rules, capture stream/history, static UI |

## SQLite Files (`data-dir`)

| File | Purpose |
| --- | --- |
| `select.db` | Group selections and `/dialers` overrides (WAL) |
| `config.db` | `PATCH /configs` overrides (`enable-persist-runtime-config: true`) |
| `history.db` | Delay test history (`enable-save-test-history: true`) |
| `stat.db` | Cumulative traffic totals |
| `fakeip.db` | Fake-IP snapshot across restarts |
| `route.db` / `mitm.db` / `cert.db` / `capture.db` | Dynamic rules, MITM CA/rules, capture records |
