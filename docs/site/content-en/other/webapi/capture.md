---
title: Capture API
sidebar_label: Capture
sidebar_position: 3.09
description: Turn capture on, search recorded requests and follow them live.
tag: API
---

# Capture API

Reads the connections and requests recorded by [`capture`](/docs/config/capture/). HTTPS content is only visible for hosts decrypted by [MITM](/docs/other/webapi/mitm/). The Clash API has none of these endpoints.

> Warning: Records can contain cookies, passwords and other private data.

## `GET /capture/status`

Returns the state of capture and MITM.

```json
{
  "capture_enabled": true,
  "mitm_enabled": false,
  "ca_ready": true,
  "ca_source": "cert.db",
  "ca_fingerprint": "<sha256-hex>",
  "hosts_count": 1,
  "rules_count": 2,
  "captured_count": 13,
  "max_entries": 2000,
  "captured_size": 48213,
  "max_connection_size": 1048576,
  "max_size": 536870912,
  "persist": { "dropped_writes": 0, "failed_writes": 0 }
}
```

| Field | Description |
| --- | --- |
| `capture_enabled`, `mitm_enabled` | The two switches |
| `ca_ready`, `ca_source`, `ca_fingerprint` | As in [`GET /mitm/ca`](/docs/other/webapi/mitm/#get-mitm-ca) |
| `hosts_count`, `rules_count` | Number of MITM hosts and rewrite rules |
| `captured_count`, `max_entries` | Number of records and its limit |
| `captured_size`, `max_size` | Bytes of saved content and its limit |
| `max_connection_size` | Bytes of content that are saved of each connection |
| `persist` | Records that could not be written to `capture.db` |

## `PATCH /capture/status`

Turns capture or MITM on or off.

```sh
curl -X PATCH -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"capture_enabled":true}' http://127.0.0.1:19090/capture/status
```

| Body field | Type | Description |
| --- | --- | --- |
| `capture_enabled` | boolean | Record connections and requests |
| `max_connection_size` | integer | Bytes of content to save of each connection, at most `max_size`. Open connections use the new value too |
| `mitm_enabled` | boolean | Decrypt and rewrite. Creates the CA if there is none |

At least one field is required. The answer is `200` with the new status, `400` for an unknown field or wrong type, or `500` if the CA cannot be created. The change is not saved: a reload or restart uses the YAML values again.

## `GET /capture/requests`

Returns recorded requests, newest first and without headers and bodies.

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" \
  'http://127.0.0.1:19090/capture/requests?host=example.org&method=GET&limit=20'
```

| Query | Type | Description |
| --- | --- | --- |
| `search` | string | Text to find in the URL, host, method, protocol, status, rules, process, UID, addresses, ASN, DNS query, inbound and outbound. `q` is a short form |
| `host` | string | Part of the host name |
| `protocol` | string | Such as `http`, `https`, `ws`, `wss`, `tls`, `quic`, `ssh`, `dns`, `icmp`, `tcp` or `udp`. Several are separated by commas |
| `network` | string | `tcp`, `udp` or `icmp` |
| `process` | string | Part of the name or path of the process. On Android, of the package name |
| `connection_id` | integer | Records of one connection |
| `method` | string | HTTP method |
| `status` | integer | HTTP status code |
| `mitm`, `rewritten` | boolean | `true` or `false` |
| `limit` | integer | Number of records. Default and maximum are `max-entries` |
| `before_id` | integer | Only records with a smaller ID, to load the next page |

All filters must match. Empty values are ignored. An invalid value gives `400`.

```json
{
  "requests": [
    {
      "id": 16,
      "timestamp": "2026-12-23T07:30:29.567761761Z",
      "protocol": "http",
      "method": "GET",
      "scheme": "http",
      "host": "api.example.org",
      "url": "http://api.example.org/hello",
      "status": 200,
      "duration_ms": 21,
      "mitm": false,
      "rewritten": true,
      "matched_rules": ["debug-header"],
      "request_size": 0,
      "response_size": 11,
      "frame_count": 0,
      "captured_size": 11,
      "limited": false,
      "connection": {
        "id": 9,
        "network": "tcp",
        "source": "127.0.0.1:47590",
        "destination": "api.example.org:80",
        "started_ms": 1798011029546,
        "ended_ms": 1798011029568,
        "close": "fin",
        "closed_by": "client"
      },
      "metadata": {
        "inbound": "local-mixed",
        "outbound": "DIRECT",
        "chains": ["DIRECT", "default"],
        "rule": "DOMAIN-SUFFIX:example.org",
        "process": "curl",
        "process_path": "/usr/bin/curl",
        "uid": 1000,
        "destination_ip": "192.0.2.10",
        "asn": 64500,
        "as_name": "Example Net"
      },
      "error": null
    }
  ]
}
```

| Field | Description |
| --- | --- |
| `id` | Number of the record, higher for newer ones |
| `timestamp` | Start of the request |
| `protocol` | As in the filter `protocol` |
| `method`, `scheme`, `host`, `url`, `status` | From the request and response. `host` includes a port that is not the default. For a protocol other than HTTP, `method` is `STREAM` (TCP) or `DATAGRAM` (UDP and ICMP), `status` is `0`, and `url` looks like `ssh://host.example.org:22` |
| `duration_ms` | Duration in milliseconds |
| `mitm` | Whether HTTPS was decrypted |
| `rewritten`, `matched_rules` | Whether the request was rewritten, and by which rules |
| `request_size`, `response_size` | Body size in bytes. For a protocol other than HTTP, the data of each direction |
| `frame_count` | Number of recorded [frames](#get-capture-requests-id-frames) |
| `captured_size` | Bytes of saved content |
| `limited` | Whether content was not saved because of `max-connection-size` |
| `connection` | The connection, see below |
| `metadata` | Route and source of the connection, see below |
| `error` | Error text, or `null` |

| Field in `connection` | Description |
| --- | --- |
| `id` | Number of the connection, the same for all its records |
| `network`, `source`, `destination` | The five-tuple: network, and address and port of both sides |
| `started_ms`, `ended_ms` | Start and end in Unix milliseconds. `ended_ms` is `null` while the connection is open |
| `close` | `fin`, `rst`, `timeout` (UDP and ICMP that were idle) or `closed` (by calibox) |
| `closed_by` | The side that sent FIN or RST first: `client` or `server` |

| Field in `metadata` | Description |
| --- | --- |
| `inbound`, `outbound` | Names of the inbound and the node |
| `chains`, `rule` | Path from node to group, and the rule that matched |
| `process`, `process_path`, `uid`, `gid`, `mark` | App that opened the connection. On Android, `process` is the package name |
| `user` | User of the inbound |
| `destination_ip`, `asn`, `as_name` | IP address of the destination and its autonomous system |
| `query`, `query_type` | For DNS |
| `quic_version` | For QUIC |
| `icmp_id` | For ICMP |
| `upgrade` | `websocket` for WebSocket |
| `port` | Destination port, for protocols other than HTTP |
| `sni`, `alpn`, `tls_version` | For TLS that is not decrypted. QUIC only has `sni` |
| `client_banner`, `server_banner` | For SSH |

Fields that do not apply or are unknown are left out. `sni`, `alpn` and `tls_version` can also be `null`.

## `DELETE /capture/requests`

Deletes all records. The answer is `204`.

## `GET /capture/requests/{id}`

Returns one record with headers and bodies. It has all fields of the list, and the following ones.

```json
{
  "id": 16,
  "timestamp": "2026-12-23T07:30:29.567761761Z",
  "protocol": "http",
  "method": "GET",
  "scheme": "http",
  "host": "api.example.org",
  "url": "http://api.example.org/hello",
  "status": 200,
  "duration_ms": 21,
  "mitm": false,
  "rewritten": true,
  "matched_rules": ["debug-header"],
  "request_size": 0,
  "response_size": 11,
  "frame_count": 0,
  "captured_size": 11,
  "limited": false,
  "connection": {
    "id": 9,
    "network": "tcp",
    "source": "127.0.0.1:47590",
    "destination": "api.example.org:80",
    "started_ms": 1798011029546,
    "ended_ms": 1798011029568,
    "close": "fin",
    "closed_by": "client"
  },
  "request_headers": [["host", "api.example.org"], ["user-agent", "curl/8.24.0"], ["accept", "*/*"]],
  "request_body": null,
  "request_body_encoding": "none",
  "request_body_truncated": false,
  "response_headers": [["Content-Type", "application/json"], ["Content-Length", "11"]],
  "response_body": "{\"ok\":true}",
  "response_body_encoding": "utf8",
  "response_body_truncated": false,
  "rewrite_diff": {
    "original_request_headers": [["host", "api.example.org"], ["user-agent", "curl/8.24.0"], ["accept", "*/*"]],
    "rewritten_request_headers": [
      ["host", "api.example.org"],
      ["user-agent", "curl/8.24.0"],
      ["accept", "*/*"],
      ["X-Debug", "1"]
    ]
  },
  "metadata": {
    "inbound": "local-mixed",
    "outbound": "DIRECT",
    "chains": ["DIRECT", "default"],
    "rule": "DOMAIN-SUFFIX:example.org",
    "process": "curl",
    "process_path": "/usr/bin/curl",
    "uid": 1000,
    "destination_ip": "192.0.2.10",
    "asn": 64500,
    "as_name": "Example Net"
  },
  "error": null
}
```

| Field | Description |
| --- | --- |
| `request_headers`, `response_headers` | Pairs of name and value, in the original order |
| `request_body`, `response_body` | The recorded body, or `null` |
| `*_body_encoding` | `utf8` for text, `base64` for binary data, `none` without a recorded body |
| `*_body_truncated` | Whether the body was longer than `max-body-size` or the limit of the connection |
| `rewrite_diff` | Values before and after rewriting. Only for rewritten requests |

The names in `rewrite_diff` are `original_` and `rewritten_`, followed by `url`, `request_headers`, `request_body`, `response_headers` or `response_body`. Only what was changed is listed.

An unknown ID gives `404`, and an ID that is not a number `400`.

## `GET /capture/requests/{id}/frames`

Returns the WebSocket messages, packets or raw data blocks of one record.

| Query | Type | Default | Description |
| --- | --- | --- | --- |
| `offset` | integer | `0` | Frames to skip |
| `limit` | integer | `200` | Number of frames, up to `2048` |

```json
{
  "exchange_id": 15,
  "total": 4,
  "offset": 1,
  "limit": 1,
  "frames": [
    {
      "exchange_id": 15,
      "seq": 2,
      "direction": "s2c",
      "timestamp_ms": 1798010994781,
      "protocol_tag": "websocket",
      "opcode": "text",
      "fin": true,
      "summary": "WS text (5 B)",
      "length": 5,
      "payload_base64": "aGVsbG8=",
      "text_preview": "hello"
    }
  ]
}
```

| Field | Description |
| --- | --- |
| `total` | Number of frames saved for this record, at most `16384`. `frame_count` of the record counts all |
| `seq` | Number within the record, from 1 |
| `direction` | `c2s` for client to server, `s2c` for server to client |
| `timestamp_ms` | Unix time in milliseconds |
| `protocol_tag` | `websocket`, or the `protocol` of the record |
| `opcode` | WebSocket only: `text`, `binary`, `continuation`, `close`, `ping`, `pong` or `reserved` |
| `fin` | WebSocket only: whether this is the last frame of the message |
| `summary` | Short description |
| `length` | Original length in bytes |
| `payload_base64` | Recorded data, which can be shorter than `length` |
| `text_preview` | Start of the data as text, or `null` |

The errors are those of `GET /capture/requests/{id}`, and `400` for an invalid query value.

## `GET /capture/ws`

Sends new records and frames over WebSocket. A normal HTTP request gets `400`. Earlier records are not sent.

| Query | Type | Description |
| --- | --- | --- |
| `exchange_id` | integer | Only messages for this record |
| `token` | string | See [Authentication](/docs/other/webapi/requests/#authentication) |

```json
{"type":"exchange","data":{"id":15,"timestamp":"2026-12-23T07:29:54.779007552Z","protocol":"ws","method":"GET","scheme":"http","host":"api.example.org","url":"http://api.example.org/chat","status":101,"duration_ms":2,"mitm":false,"rewritten":false,"matched_rules":[],"request_size":0,"response_size":0,"frame_count":0,"captured_size":0,"limited":false,"connection":{"id":8,"network":"tcp","source":"127.0.0.1:47590","destination":"api.example.org:80","started_ms":1798010994778,"ended_ms":null,"close":null,"closed_by":null},"metadata":{"inbound":"local-mixed","outbound":"DIRECT","chains":["DIRECT","default"],"rule":"DOMAIN-SUFFIX:example.org","process":"curl","uid":1000,"upgrade":"websocket"},"error":null}}
{"type":"frame","exchange_id":15,"data":{"exchange_id":15,"seq":1,"direction":"c2s","timestamp_ms":1798010994780,"protocol_tag":"websocket","opcode":"text","fin":true,"summary":"WS text (5 B)","length":5,"payload_base64":"aGVsbG8=","text_preview":"hello"}}
{"type":"lagged","skipped":12}
```

| `type` | Content |
| --- | --- |
| `exchange` | `data` is a record as in `GET /capture/requests`. It is sent again when the record changes |
| `frame` | `data` is a frame as in `GET /capture/requests/{id}/frames`, with at most 16 KiB of data |
| `lagged` | The client was too slow. `skipped` is the number of lost messages |
