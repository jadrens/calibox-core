---
title: Connections and stats API
sidebar_label: Connections & stats
sidebar_position: 3.04
description: Active connections, traffic totals and users.
tag: API
---

# Connections and stats API

Counters depend on the switches in [`stats`](/docs/config/stats/). They can be changed with [`PATCH /configs`](/docs/other/webapi/configs/#patch-configs).

## `GET /connections`

Returns the active connections and the traffic totals. A normal HTTP request gets one snapshot. A WebSocket gets one after the handshake and then one per `interval`; see [Streams](/docs/other/webapi/streams/).

| Query | Type | Default | Description |
| --- | --- | --- | --- |
| `interval` | integer | `1000` | WebSocket only. Milliseconds, `100` to `60000` |

```json
{
  "uploadTotal": 990,
  "downloadTotal": 5417,
  "inbounds": { "local-mixed": { "upload": 990, "download": 5417 } },
  "outbounds": { "DIRECT": { "upload": 990, "download": 5417 } },
  "connections": [
    {
      "id": "10",
      "start": "2026-12-23T07:28:25.469293809Z",
      "upload": 89,
      "download": 3119,
      "chains": ["DIRECT", "default"],
      "rule": "DOMAIN-SUFFIX",
      "rulePayload": "example.org",
      "metadata": {
        "network": "tcp",
        "type": "local-mixed",
        "inboundName": "local-mixed",
        "sourceIP": "127.0.0.1",
        "sourcePort": "47660",
        "host": "api.example.org",
        "destinationIP": "",
        "destinationPort": "80",
        "sniffHost": "",
        "process": "curl",
        "processPath": "/usr/bin/curl",
        "uid": 1000
      }
    }
  ]
}
```

| Field | Description |
| --- | --- |
| `uploadTotal`, `downloadTotal` | Traffic of active and closed connections |
| `inbounds`, `outbounds` | The same traffic by inbound and by node |
| `id` | Number as a string, unique while the core runs |
| `start` | Time when the connection was opened |
| `upload`, `download` | Traffic of this connection |
| `chains` | The path from node to group: the first entry is the node, the last one the group named in the rule |
| `rule`, `rulePayload` | The rule that matched. Empty if none did, for example in `global` mode |
| `metadata.network` | `tcp`, `udp` or `icmp` |
| `metadata.type`, `metadata.inboundName` | Name of the inbound |
| `metadata.sourceIP`, `sourcePort` | Address of the client |
| `metadata.host`, `destinationPort` | Destination, a domain or an IP, and its port |
| `metadata.destinationIP` | Destination if `host` is an IP, otherwise empty |
| `metadata.sniffHost` | Domain found by the [sniffer](/docs/config/sniffer/). Empty if none was found, or if it was not read because no rule needed it |
| `metadata.process`, `processPath`, `uid` | The app that opened the connection. Empty or `null` if unknown or [not looked up](/docs/config/perf/#perf-route) |

An `interval` out of range gives `400`, also without a WebSocket. With both `stats.connections` and `stats.apps` off, connections are not listed.

Unlike in Clash, `metadata.type` is the name of the inbound, not its protocol. `inbounds` and `outbounds` are extra fields.

## `DELETE /connections`

Closes all listed connections. The answer is `204`, also if there were none.

## `DELETE /connections/{id}`

Closes one connection. The answer is `204`, or `404` if no connection has this ID.

```sh
curl -X DELETE -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/connections/10
```

## `GET /stats`

Returns traffic by node, inbound, user, domain and app. The Clash API has no such endpoint.

```json
{
  "config": { "persist": false, "users": true, "connections": true, "apps": true },
  "up": 183,
  "down": 1275,
  "uploadTotal": 544,
  "downloadTotal": 1899,
  "activeConnections": 0,
  "closedConnections": 6,
  "totalConnections": 6,
  "outbounds": [{ "key": "DIRECT", "upload": 451, "download": 1743, "connections": 5, "active": 0 }],
  "inbounds": [{ "key": "local-mixed", "upload": 365, "download": 1587, "connections": 4, "active": 0 }],
  "users": [{ "key": "alice", "upload": 179, "download": 312, "connections": 2, "active": 0 }],
  "domains": [{ "key": "www.example.org", "upload": 366, "download": 624, "connections": 4, "active": 0 }],
  "apps": [
    { "key": "curl", "process": "curl", "uid": 1000, "upload": 451, "download": 1743, "connections": 5, "active": 0 }
  ]
}
```

| Field | Description |
| --- | --- |
| `config` | The [`stats`](/docs/config/stats/) switches in effect |
| `up`, `down` | Current speed |
| `uploadTotal`, `downloadTotal` | Traffic of active and closed connections |
| `activeConnections`, `closedConnections`, `totalConnections` | Number of connections |
| `outbounds`, `inbounds`, `users`, `domains`, `apps` | Lists sorted by traffic, highest first |
| `key` | Name of the entry. In `domains` also an IP, if no domain is known. In `apps` it is `unknown` if the app is not known |
| `upload`, `download` | Traffic of the entry |
| `connections`, `active` | All connections of the entry, and those still open |
| `process`, `uid` | Only in `apps`. If unknown, `process` is empty and `uid` is `null` |

`users`, `domains` and `apps` hold up to [`stats-max-buckets`](/docs/config/perf/) entries each. Traffic beyond that is counted under `(other)`.

## `DELETE /stats`

Removes closed connections from the totals and empties `stat.db`. Active connections stay open and remain counted. Users with a `traffic-limit` keep their usage, so the quota cannot be reset this way. The answer is `204`.

## `GET /users`

Returns the usage of the global [users](/docs/config/users/). The Clash API has no such endpoint.

```json
{
  "users": {
    "alice": {
      "name": "alice",
      "id": "7",
      "upload": 179,
      "download": 312,
      "limit": 10737418240,
      "remaining": 10737417749,
      "active": 0
    },
    "bob": {
      "name": "bob",
      "id": null,
      "upload": 0,
      "download": 0,
      "limit": null,
      "remaining": null,
      "active": 0
    }
  }
}
```

| Field | Description |
| --- | --- |
| `name` | Name of the user |
| `id` | `id` from the configuration as a string, or `null` |
| `upload`, `download` | Traffic of the user |
| `limit` | `traffic-limit` in bytes, or `null` |
| `remaining` | Bytes left, or `null` without a limit |
| `active` | Open sessions |
