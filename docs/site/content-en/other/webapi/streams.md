---
title: Streams API
sidebar_label: Streams
sidebar_position: 3.05
description: Live traffic, logs and memory over HTTP or WebSocket.
tag: API
---

# Streams API

A stream sends JSON objects until the client disconnects. The transport depends on the request:

| Request | Transport |
| --- | --- |
| Normal `GET` | HTTP response that stays open, with one JSON object per line |
| WebSocket handshake | One text message per object |

```sh
curl -N -H "Authorization: Bearer $CALIBOX_SECRET" 'http://127.0.0.1:19090/traffic?interval=2000'
```

Rules for all streams:

- A stream ends when the [listeners are rebuilt](/docs/other/webapi/requests/#changes-that-rebuild-the-listeners). Clients must reconnect.
- Messages from the client are ignored.
- A WebSocket client that accepts no data for 10 seconds is disconnected.

Two streams are described on other pages: [`GET /connections`](/docs/other/webapi/connections/#get-connections) and [`GET /capture/ws`](/docs/other/webapi/capture/#get-capture-ws). They stream over WebSocket only. A normal request gets one snapshot from the first and `400` from the second.

## `GET /traffic`

Sends speed and totals. The first message comes at once.

| Query | Type | Default | Description |
| --- | --- | --- | --- |
| `interval` | integer | `1000` | Milliseconds between messages, `100` to `60000`. Other values give `400` |

```json
{"down":1275,"downTotal":1899,"up":183,"upTotal":544}
{"down":624,"downTotal":1899,"up":361,"upTotal":544}
```

| Field | Description |
| --- | --- |
| `up`, `down` | Bytes per second |
| `upTotal`, `downTotal` | Traffic of active and closed connections |

## `GET /logs`

Sends new log entries as they are written. Earlier entries are not repeated.

| Query | Type | Default | Description |
| --- | --- | --- | --- |
| `level` | string | `log-level` in the configuration | Lowest level to send: `debug`, `info`, `warning` or `error`. `silent` sends nothing. An unknown value counts as the default |

```json
{"type":"debug","payload":"route inbound=local-mixed host=www.example.org port=80 network=tcp target=default"}
{"type":"info","payload":"tcp inbound=local-mixed outbound=DIRECT"}
```

| Field | Description |
| --- | --- |
| `type` | `debug`, `info`, `warning` or `error` |
| `payload` | Text of the entry, up to 1024 bytes |

`level` does not depend on `RUST_LOG`, which only filters the terminal output. A client that is too slow loses entries and gets a `warning` such as `skipped 12 log entries (slow consumer)`. Passwords and keys are hidden when [`redact-logs`](/docs/config/api/) is on.

## `GET /memory`

Sends the memory use of the core every second. The rate is fixed.

```json
{"inuse":63840256,"oslimit":0}
```

| Field | Description |
| --- | --- |
| `inuse` | Resident memory of the process in bytes |
| `oslimit` | Memory limit in bytes, `0` for no limit |
