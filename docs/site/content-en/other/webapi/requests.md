---
title: Requests and authentication
sidebar_label: Requests & auth
sidebar_position: 3.01
description: Base URL, secret, loopback rules, request bodies and errors.
tag: API
---

# Requests and authentication

All endpoints share the address in [`api.listen`](/docs/config/api/). The base URL is `http://127.0.0.1:19090` by default. The controller speaks plain HTTP and WebSocket. Put a reverse proxy in front of it for HTTPS.

```sh
export CALIBOX_SECRET='<api-secret>'
curl -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/version
```

The examples on these pages use the variable `CALIBOX_SECRET`.

## Authentication

With a `secret`, every request needs this header:

```text
Authorization: Bearer <api-secret>
```

A WebSocket client that cannot set headers, such as a browser, passes the URL-encoded secret in the query:

```text
ws://127.0.0.1:19090/traffic?token=<api-secret>
```

- `?token=` only works for a WebSocket handshake. A normal HTTP request with it gets `401`.
- If both are sent, a Bearer header is used and the query is ignored.
- Files under `/ui/` and CORS preflight requests need no secret.

## Without a secret

An empty `secret` is only possible on a loopback address. The controller then checks where a request comes from, and answers `403` if a check fails:

| Header | Allowed |
| --- | --- |
| `Host` | `localhost` or a loopback IP |
| `Origin` | Absent, or a `localhost` or loopback IP origin on any port |
| `Sec-Fetch-Site` | Absent, `same-origin` or `none`; any value if `Origin` is an allowed one |

These checks stop websites from calling the API through your browser. They are not used when a `secret` is set.

Without a `secret`, only the following operations are permitted; all other endpoints return `403` with an explanation:

- Status queries and streams (`GET /`, `/version`, `/warnings`, `/configs`, `/configs/overrides`, `/proxies*`, `/group*`, `/dialers*`, `/rules`, `/route/slots`, `/route/rules`, `/users`, `/stats`, `/stats/history`, `/connections`, `/traffic`, `/logs`, `/memory`, `/dns/query`, `/mitm/ca`, `/mitm/hosts`, `/mitm/rules`, `/capture/status`)
- Node selection, delay tests, connection closing and cache flushes (`PUT`/`DELETE /proxies/{name}`, `PUT`/`DELETE /dialers/{name}`, `GET /proxies/{name}/delay`, `GET /group/{name}/delay`, `DELETE /connections*`, `POST /cache/dns/flush`, `POST /cache/fakeip/flush`, `POST /network/changed`)
- Reloading the startup configuration file (`PUT /configs` with an empty body or `path` equal to the startup file and no `payload`)

A `secret` is required for `PUT /configs` (with `payload` or another `path`), `PATCH /configs`, `DELETE /configs/overrides*`, `POST /restart`, `POST /upgrade*`, `DELETE /stats*`, `POST`/`PATCH`/`DELETE /route/rules*`, `GET /mitm/ca.crt`, `POST /mitm/ca/regenerate`, `PUT /mitm/hosts`, `POST`/`PATCH`/`DELETE /mitm/rules*`, `PATCH /capture/status`, `GET`/`DELETE /capture/requests*` and `GET /capture/ws`. In addition, `GET`/`PUT /config/file` and `POST /config/file/check` require both a `secret` and `api.manage: true`, or they return `403`.

## Browser access

Responses allow every origin (`Access-Control-Allow-Origin: *`), the methods `GET`, `POST`, `PUT`, `PATCH` and `DELETE`, and the headers `Authorization` and `Content-Type`. Requests from a public website to a private network address are allowed too. A dashboard on another host therefore needs the `secret`, but no extra setting.

## Bodies

- Request bodies are JSON objects, up to 2 MiB. `Content-Type` is not checked.
- `/configs`, `/config/file*` and `/capture/status` reject unknown fields. Other endpoints ignore them, so check the spelling.
- Responses are JSON unless the endpoint says otherwise. `204` has no body.
- Percent-encode names in the path, for example `/proxies/My%20Group`.
- Traffic is counted in bytes and speed in bytes per second. Times are UTC in RFC 3339 format. `created_at` and `updated_at` are Unix seconds.

## Status codes

An error has a short, fixed message. The reason is in the core's log. `/config/file*` is an exception: on validation or reload failure, `message` contains the reason without credentials.

```json
{ "message": "Bad request" }
```

| Status | Meaning |
| --- | --- |
| `200` | Success, with a body |
| `201` | A rule was created |
| `204` | Success, without a body |
| `400` | Invalid parameter, body or value, or the configuration was rejected |
| `401` | Missing or wrong secret |
| `403` | A check for requests [without a secret](#without-a-secret) failed, or `api.manage` is `false` |
| `404` | Unknown path, name or ID |
| `405` | The path exists, but not with this method |
| `409` | The configuration file on disk changed since the given `revision` |
| `413` | The body is larger than 2 MiB |
| `500` | The core could not finish the operation, for example a database write |
| `501` | The function is not available in this configuration |
| `504` | A delay test failed or timed out |

`401`, `404` for an unknown path, `405`, `413` and `500` are possible on most endpoints, so the other pages do not repeat them.

The body is plain text instead of JSON for `413`, for a WebSocket handshake with missing headers, and for a missing or malformed query parameter of `/dns/query` and the delay tests.

## Changes that rebuild the listeners

Some endpoints rebuild the DNS server, all inbounds and the controller itself. Their pages say so. A rebuild closes all proxied connections and ends all streams, so clients must reconnect. If the new listeners cannot start, the previous ones are started again and the request returns `500`.

## Compared with Clash

Clash clients can use the endpoints for version, configuration, proxies, groups, delay tests, rules, connections, traffic, logs, memory and DNS queries. The pages note where the behavior differs. There are no `/providers` endpoints.
