---
title: Proxies and groups API
sidebar_label: Proxies & groups
sidebar_position: 3.03
description: List nodes and groups, switch the selection, test delay and change dialers.
tag: API
---

# Proxies and groups API

Nodes and groups share one namespace. Percent-encode names in the path.

## `GET /proxies`

Returns all nodes and groups by name, including the built-in `DIRECT`, `REJECT` and `GLOBAL`. Hidden `dialer` groups are left out.

```json
{
  "proxies": {
    "default": {
      "name": "default",
      "type": "Selector",
      "now": "DIRECT",
      "all": ["DIRECT", "edge", "edge-2"],
      "switch-behavior": "reset-conn",
      "alive": true,
      "history": [{ "time": "2026-12-23T07:28:44.779007552Z", "delay": 21 }]
    },
    "edge-2": {
      "name": "edge-2",
      "type": "Socks5",
      "udp": true,
      "layer": "l4ut",
      "dialer-proxy": "pool",
      "history": []
    },
    "DIRECT": { "name": "DIRECT", "type": "Direct", "udp": true, "layer": "l3", "history": [] }
  }
}
```

| Field | Description |
| --- | --- |
| `type` | `Selector`, `URLTest`, `Fallback`, or `LoadBalance` for a group. For a node `Direct`, `DirectLab`, `Reject`, `Http` (also for `https`), `Socks5`, `Hysteria2`, `VLESS`, `WireGuard`, `Tailscale`, otherwise the `type` from the configuration |
| `now`, `all` | Groups only: selected member (empty string for `LoadBalance`) and all members |
| `fixed` | `URLTest` and `Fallback` only: member pinned via `PUT`. Absent when unpinned |
| `testUrl`, `expectedStatus` | Automatic groups only: configured probe URL and expected HTTP status |
| `hidden`, `icon` | Groups only: present when `hide-and-seek: true` or `icon` is configured |
| `switch-behavior` | Groups only: what happens to connections on a switch, see [groups](/docs/config/group/) |
| `udp` | Whether the node carries UDP. Absent for groups and `REJECT` |
| `layer` | The [traffic level](/docs/config/outbounds/#traffic-levels) of the node: `l3`, `l4ut` or `l4t`. Absent for groups and `REJECT` |
| `transport` | What the protocol runs over. For `vless`, `lfp`, `ss` and `ss2022` this is `transport.type`, or `dirtls` if DirTLS is on. For `tsubasa` it is `transport`, followed by `look` if set, like `faketcp-tls`. For `https` it is `tls`. For `naive` it is `quic` with `quic: true`, otherwise absent. Absent for all other types |
| `dialer-proxy` | The configured upstream hop. Absent if there is none |
| `alive` | Whether the last delay test succeeded. Also `false` after [`max-failed-times`](/docs/config/group/#health-checks) failed connections in a row. Absent before the first test. `false` for a node disabled by [`on-unprivileged`](/docs/config/config/#config-on-unprivileged) |
| `history` | Up to 10 delay tests, oldest first. `delay` is in milliseconds, `0` means failed |

## `GET /proxies/{name}`

Returns one entry of `/proxies`, without the outer object. An unknown name gives `404`.

## `PUT /proxies/{name}`

Selects a member of a group. For `Selector` the choice is saved in `select.db`. For `URLTest` and `Fallback`, it pins the member (`fixed`). `LoadBalance` returns `400`.

```sh
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"name":"edge"}' http://127.0.0.1:19090/proxies/default
```

| Body field | Type | Description |
| --- | --- | --- |
| `name` | string | The member to select. Required |

| Status | Meaning |
| --- | --- |
| `204` | Selected, or it was already selected |
| `400` | Not a member, `{name}` is not a visible group or is `LoadBalance`, or the dialer chain would be invalid |
| `404` | Unknown name |

`Selector` choices are saved in `select.db`. Open connections are handled as set in `switch-behavior`; by default they are closed.

## `DELETE /proxies/{name}`

Releases the manually pinned member (`fixed`) of a `URLTest` or `Fallback` group and restores automatic selection.

| Status | Meaning |
| --- | --- |
| `204` | Released |
| `400` | `{name}` is not a `URLTest` or `Fallback` group |
| `404` | Unknown name |

## `GET /proxies/{name}/delay`

Tests a node or group with an HTTP request through it. A group is tested through its selected member. Use a URL you trust, because the core really requests it.

```sh
curl -G -H "Authorization: Bearer $CALIBOX_SECRET" \
  --data-urlencode 'url=http://www.example.org/generate_204' \
  -d expected=204 http://127.0.0.1:19090/proxies/edge/delay
```

| Query | Type | Default | Description |
| --- | --- | --- | --- |
| `url` | string | Required | `http://` or `https://`, without credentials |
| `timeout` | integer | `5000` | Milliseconds, `1` to `60000` |
| `expected` | string | Any status | Accepted status codes: `204`, `200-299`, or several separated by `/` or `,`. `*` accepts any |
| `unified` | boolean | `unified-delay` in the [configuration](/docs/other/webapi/configs/#patch-configs) | `true` measures only one HTTP round trip; `false` also counts connecting and TLS |

```json
{ "delay": 36 }
```

`delay` is in milliseconds. With `unified`, the test sends `HEAD` requests, otherwise `GET`.

| Status | Meaning |
| --- | --- |
| `200` | The test succeeded |
| `400` | Missing or invalid parameter |
| `404` | Unknown name |
| `504` | No answer in time, connection error or unexpected status |

The result is added to `history`, also after a failure. For a group, the tested node gets the entry too. With [`config.persist.test-history`](/docs/config/config/), it is saved in `history.db`.

## `GET /group`

Returns only the groups, as a list. The entries are the same as in `/proxies`.

```json
{
  "proxies": [
    {
      "name": "default",
      "type": "Selector",
      "now": "DIRECT",
      "all": ["DIRECT", "edge", "edge-2"],
      "switch-behavior": "reset-conn",
      "alive": true,
      "history": [{ "time": "2026-12-23T07:28:44.779007552Z", "delay": 21 }]
    }
  ]
}
```

## `GET /group/{name}/delay`

Tests all members of a group at the same time. The parameters are those of [`GET /proxies/{name}/delay`](#get-proxies-name-delay). For automatic groups (`URLTest`, `Fallback`, `LoadBalance`), `url` may be omitted to use the group's configured `url`, `timeout` and `expected-status`; for `URLTest` and `Fallback`, it also releases `fixed` and re-selects based on the fresh results.

```json
{ "DIRECT": 21, "edge": 36, "edge-2": 0 }
```

The answer has the delay of each member. A failed member is listed with `0`, so the status is `200` even if all fail. An unknown group or hidden `dialer` group gives `404`, and an invalid parameter `400`. The results are added to `history`; `LoadBalance` records the minimum alive delay while other groups record their selected member's result. The number of parallel tests is limited by [`probe-concurrency`](/docs/config/perf/).

## `GET /dialers`

Shows how each node reaches its server: directly or through another node. The Clash API has no such endpoint. The answer has one entry per proxy node. Nodes of the types `direct`, `direct-lab` and `reject` are not listed, but can be `candidates`. The example shows one entry.

```json
{
  "dialers": {
    "edge": {
      "name": "edge",
      "default": "DIRECT",
      "override": null,
      "selected": "DIRECT",
      "now": "DIRECT",
      "locked": false,
      "groups": [{ "name": "pool", "all": ["DIRECT", "hop-a"], "now": "DIRECT" }],
      "candidates": ["DIRECT", "edge-2", "hop-a"]
    }
  }
}
```

## `GET /dialers/{name}`

Returns the entry of one node, or `404`.

```json
{
  "name": "edge-2",
  "default": "pool",
  "override": "hop-a",
  "selected": "hop-a",
  "now": "hop-a",
  "locked": false,
  "groups": [{ "name": "pool", "all": ["DIRECT", "hop-a"], "now": "DIRECT" }],
  "candidates": ["DIRECT", "edge", "hop-a"]
}
```

| Field | Description |
| --- | --- |
| `default` | `dialer-proxy` from the configuration, or `DIRECT` |
| `override` | Choice made with `PUT`, or `null` |
| `selected` | `override` if set, otherwise `default` |
| `now` | The hop in use. If `selected` is a group, this is its current member |
| `locked` | Whether the node allows no override |
| `groups` | `dialer` groups this node may use |
| `candidates` | Nodes this node may use as a hop. A node that would form a loop is listed too, but `PUT` refuses it |

## `PUT /dialers/{name}`

Sets the upstream hop of a node. The body is `{"name":"hop-a"}`, with a `dialer` group or a node.

If the node sets [`allowed-dialer-group`](/docs/config/group/), only those groups and their members are allowed.

| Status | Meaning |
| --- | --- |
| `204` | Set |
| `400` | Not allowed, a loop, or the hop cannot carry the protocol of the node |
| `404` | Unknown node |

The choice is saved in `select.db`. Connections through this node are handled as set in the `switch-behavior` of the groups involved.

To change the member of a `dialer` group, use `PUT /proxies/{name}`. This requires `hide-and-seek: false` on the group.

## `DELETE /dialers/{name}`

Removes the override, so that `default` is used again. The answer is `204`, also if there was no override, and `404` for an unknown node.
