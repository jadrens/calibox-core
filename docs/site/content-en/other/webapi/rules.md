---
title: Route rules API
sidebar_label: Route rules
sidebar_position: 3.07
description: List the rules in effect and manage dynamic rules at runtime.
tag: API
---

# Route rules API

Static rules come from [`route`](/docs/config/route/) in the YAML file. Dynamic rules are added through the API, stored in `route.db`, and inserted at a slot. The Clash API has no `/route` endpoints.

## `GET /rules`

Returns the rules in effect, in matching order. Active dynamic rules are included. `SLOT` lines are not.

```json
{
  "rules": [
    { "type": "DOMAIN", "payload": "a.example.com", "proxy": "DIRECT" },
    { "type": "DOMAIN-SUFFIX", "payload": "example.org", "proxy": "default" },
    { "type": "MATCH", "payload": "", "proxy": "DIRECT" }
  ]
}
```

`proxy` is the target of the rule.

## `GET /route/slots`

Returns the names of the slots, in order.

```json
{ "slots": ["default", "work", "bottom"] }
```

A slot is declared with a `SLOT,<name>` line in `route`. Two slots always exist: `default` is before the first rule and `bottom` before the last `MATCH`, unless they are declared elsewhere.

## `GET /route/rules`

Returns all dynamic rules, sorted by `priority` and then `id`.

```json
{
  "slots": ["default", "bottom"],
  "rules": [
    {
      "id": 4,
      "rule": "DOMAIN,video.example.com,DIRECT",
      "enabled": true,
      "priority": 100,
      "slot": "work",
      "note": null,
      "created_at": 1798011029,
      "updated_at": 1798011029
    }
  ],
  "inactive": [
    { "id": 4, "reason": "slot \"work\" is not declared in the static rules" }
  ]
}
```

| Field | Description |
| --- | --- |
| `slots` | As in `GET /route/slots` |
| `created_at`, `updated_at` | Unix seconds |
| `inactive` | Enabled rules that cannot be used now, with the reason. They become active once the cause is gone |

The other fields are explained under [`POST /route/rules`](#post-route-rules).

## `POST /route/rules`

Adds a rule.

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"rule":"DOMAIN-SUFFIX,video.example.com,default","slot":"work","priority":10,"note":"Video"}' \
  http://127.0.0.1:19090/route/rules
```

| Body field | Type | Default | Description |
| --- | --- | --- | --- |
| `rule` | string | Required | One line in the [syntax of `route`](/docs/config/route/), with a target. `SLOT` is not allowed |
| `enabled` | boolean | `true` | Whether the rule is used |
| `priority` | integer | `100` | Order within the slot, lowest first |
| `slot` | string | `default` | Slot to insert the rule at |
| `note` | string | `null` | Free text |

```json
{
  "id": 1,
  "rule": "DOMAIN-SUFFIX,video.example.com,default",
  "enabled": true,
  "priority": 10,
  "slot": "work",
  "note": "Video",
  "created_at": 1798010950,
  "updated_at": 1798010950
}
```

| Status | Meaning |
| --- | --- |
| `201` | Added. The body is the new rule |
| `400` | Invalid rule, unknown target or unknown slot, or a rule whose data is `off` in [`perf.route`](/docs/config/perf/#perf-route) |
| `501` | `route.db` could not be opened at start |

The rule applies to new connections at once. Open connections keep their route. The other endpoints for `/route/rules` also return `501` without `route.db`.

## `PATCH /route/rules/{id}`

Changes a rule. Send only the fields to change, from the table above. An empty `note` removes the note.

| Status | Meaning |
| --- | --- |
| `200` | Changed. The body is the rule |
| `400` | Invalid value or ID |
| `404` | Unknown ID |

## `DELETE /route/rules/{id}`

Deletes a rule. The answer is `204`, `404` for an unknown ID, or `400` if the ID is not a number.
