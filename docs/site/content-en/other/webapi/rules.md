---
title: Route rules API
sidebar_label: Route rules
sidebar_position: 3.07
description: List the rules in effect and manage dynamic rules at runtime.
tag: API
---

# Route rules API

Static rules come from [`route`](/docs/config/route/) in the YAML file. Dynamic rules are added through the API and inserted at a slot. They are saved in `route.db`; with [`persist.route: false`](/docs/config/config/#config-persist) they are kept until the core exits. The Clash API has no `/route` endpoints.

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

`type` is the rule type and `payload` its value, empty for `MATCH`. `proxy` is the target of the rule, or the file of a `SUB-RULE`.

## `GET /route/slots`

Returns the names of the slots, in order.

```json
{ "slots": ["default", "work", "bottom"] }
```

A slot is declared with a `SLOT,<name>` line in `route`. Two slots always exist: `default` is before the first rule, and `bottom` before the last `MATCH` or, without one, at the end. They can also be declared elsewhere.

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
| `inactive` | Enabled rules that cannot be used now, with the reason, such as a missing slot or `unknown target edge`. They become active once the cause is gone |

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
| `501` | `route.db` could not be created at start |

The rule applies to new connections at once. Open connections keep their route. Without `route.db`, `PATCH` and `DELETE` also return `501`, and `GET` returns an empty list.

## `PATCH /route/rules/{id}`

Changes a rule. Send only the fields to change, from the table above. An empty `note` removes the note. Fields with `null` stay as they are.

The whole rule is checked again. If its target no longer exists, send a new `rule` or delete it; changing only `enabled` gives `400`.

| Status | Meaning |
| --- | --- |
| `200` | Changed. The body is the rule |
| `400` | Invalid value or ID |
| `404` | Unknown ID |

## `DELETE /route/rules/{id}`

Deletes a rule. The answer is `204`, `404` for an unknown ID, or `400` if the ID is not a number.
