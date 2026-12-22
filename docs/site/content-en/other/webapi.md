---
title: WebAPI
sidebar_position: 3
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

WebAPI is a Clash-compatible controller over HTTP and WebSocket. It is implemented in `calibox-webapi` with `axum`.

**`enable`**: `boolean`

Whether to enable the HTTP/WS controller. Default value is `false`.

**`listen`**: `IP:port`

The address the controller listens on. Default value is `127.0.0.1:19090`. A non-loopback address requires a non-empty `secret`.

**`secret`**: `string`

The Bearer token for the controller. WS also accepts it as `?token=`. Required when `listen` is a non-loopback address, optional otherwise.

**`ui`**: `string`

The directory of a static dashboard, served at `/ui/` without authentication. Optional.

**`redact-logs`**: `boolean`

Whether to redact credentials and private keys from log streams. Default value is `true`.

## Auth & Errors

- When `secret` is set, REST requests must carry `Authorization: Bearer <token>`. The token is compared in constant time. WS also accepts `?token=`. Static assets under `/ui/*` do not require authentication.
- When `secret` is empty, only loopback access is allowed. `Host`, `Origin`, and `Sec-Fetch-Site` are checked.
- Upstream DNS URLs in responses are reduced to the scheme, host, and explicit port.

Errors map to the following HTTP status codes:

- `Invalid`/`InvalidDialer`: `400`
- `NotFound`: `404`
- `Timeout`: `504`
- `Unsupported`: `501`
- `Internal`: `500`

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

## Allow LAN

`allow-lan` (`bool`) in `PATCH /configs` moves `http`, `https`, `socks5` and `mixed` inbounds between loopback and all interfaces, keeping the port. Turning it on leaves an inbound already bound to a specific LAN address alone. `tproxy` and server inbounds such as VLESS are not affected. The change rebuilds the listeners and drops existing connections. `GET /configs` omits `allow-lan` when there is no such inbound.

Once it is on, any device that can reach the port can use the proxy. On a public host, set `users` on the inbound or restrict sources with a firewall first.

## SQLite Files (`data-dir`)

| File | Purpose |
| --- | --- |
| `select.db` | Group selections and `/dialers` overrides (WAL) |
| `config.db` | `PATCH /configs` overrides (`enable-persist-runtime-config: true`) |
| `history.db` | Delay test history (`enable-save-test-history: true`) |
| `stat.db` | Cumulative traffic totals |
| `fakeip.db` | Fake-IP snapshot across restarts |
| `route.db` / `mitm.db` / `cert.db` / `capture.db` | Dynamic rules, MITM CA/rules, capture records |
