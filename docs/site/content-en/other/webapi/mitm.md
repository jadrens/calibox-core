---
title: MITM API
sidebar_label: MITM
sidebar_position: 3.08
description: CA certificate, decrypted hosts and dynamic rewrite rules.
tag: API
---

# MITM API

Manages HTTPS decryption and rewriting; see [`mitm`](/docs/config/mitm/) for how it works. Turn it on or off with [`PATCH /capture/status`](/docs/other/webapi/capture/#patch-capture-status). The Clash API has none of these endpoints.

Hosts and rules set here are saved in `mitm.db`. With [`mitm.persist: false`](/docs/config/mitm/) they are kept until the core exits.

## `GET /mitm/ca.crt`

Downloads the CA certificate in PEM format, as `application/x-x509-ca-cert`. If there is no CA yet, one is created. The private key is never returned.

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" -o calibox-mitm-ca.crt http://127.0.0.1:19090/mitm/ca.crt
```

Install the certificate on the devices whose traffic is to be decrypted.

## `GET /mitm/ca`

Returns information about the CA. It does not create one.

```json
{
  "source": "cert.db",
  "common_name": "Calibox Local MITM CA",
  "fingerprint": "<sha256-hex>",
  "not_before": "2026-12-22T07:29:10.595671016Z",
  "not_after": "2036-12-20T07:29:10.595671016Z",
  "ready": true
}
```

| Field | Description |
| --- | --- |
| `source` | `cert.db` for a generated CA, `file` for `ca-cert` and `ca-key` from the configuration |
| `ready` | Whether a CA exists. If not, `fingerprint` and the dates are `null` |
| `common_name` | Name of the CA |
| `fingerprint` | SHA-256 of the certificate |
| `not_before`, `not_after` | Period in which the certificate is valid |

## `POST /mitm/ca/regenerate`

Creates a new CA and stores it in `cert.db`. The body is empty and the response is that of `GET /mitm/ca`.

Devices must install and trust the new certificate. The answer is `400` if the CA comes from files or `cert.db` cannot be written.

## `GET /mitm/hosts`

Returns which hosts are decrypted.

```json
{
  "hosts": ["*.debug.example.org"],
  "excluded_hosts": ["pin.debug.example.org"],
  "static_hosts": ["api.example.com"],
  "static_excluded_hosts": []
}
```

| Field | Description |
| --- | --- |
| `hosts`, `excluded_hosts` | Lists set through the API |
| `static_hosts`, `static_excluded_hosts` | Lists from the configuration, read-only here. `static_hosts` includes the hosts named in module files |

## `PUT /mitm/hosts`

Replaces both lists set through the API.

```sh
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"hosts":["*.debug.example.org"],"excluded_hosts":["pin.debug.example.org"]}' \
  http://127.0.0.1:19090/mitm/hosts
```

| Body field | Type | Default | Description |
| --- | --- | --- | --- |
| `hosts` | list of strings | `[]` | Hosts to decrypt, `*` is a wildcard |
| `excluded_hosts` | list of strings | `[]` | Hosts never to decrypt |

> Warning: A missing list is emptied. Always send both.

The answer is `200` with the lists of `GET /mitm/hosts`, or `400` if a pattern is invalid.

## `GET /mitm/rules`

Returns the rewrite rules added through the API. Rules from the configuration are not listed.

```json
{
  "rules": [
    {
      "id": 1,
      "name": "debug-header",
      "rule": null,
      "kind": "request-header",
      "pattern": "^https?://api\\.example\\.org",
      "action": "add",
      "target": "X-Debug",
      "value": "1",
      "enabled": true,
      "priority": 0,
      "note": null,
      "created_at": 1798010950,
      "updated_at": 1798010950
    },
    {
      "id": 2,
      "name": "dynamic-rule-1798010950",
      "rule": "^https?://ads\\.example\\.com/.* - reject-dict",
      "kind": null,
      "pattern": null,
      "action": null,
      "target": null,
      "value": null,
      "enabled": true,
      "priority": 5,
      "note": "Ads",
      "created_at": 1798010950,
      "updated_at": 1798010950
    }
  ]
}
```

## `POST /mitm/rules`

Adds a rewrite rule. Either send `rule`, or send `kind`, `pattern` and `action`.

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"rule":"^https?://ads\\.example\\.com/.* - reject-dict","priority":5,"note":"Ads"}' \
  http://127.0.0.1:19090/mitm/rules
```

| Body field | Type | Default | Description |
| --- | --- | --- | --- |
| `rule` | string | | One line in the syntax of [`rewrite-rules`](/docs/config/mitm/) |
| `kind` | string | | `url`, `request-header`, `response-header`, `request-body` or `response-body` |
| `pattern`, `action`, `target`, `value` | string | | As in [`mitm.rewrites`](/docs/config/mitm/#mitm-rewrites) |
| `name` | string | `dynamic-rule-<time>` | Name, shown in `matched_rules` of captured requests |
| `enabled` | boolean | `true` | Whether the rule is used |
| `priority` | integer | `0` | Order, lowest first |
| `note` | string | `null` | Free text |

The answer is `201` with the new rule, or `400` if the rule is invalid.

```json
{
  "id": 2,
  "name": "dynamic-rule-1798010950",
  "rule": "^https?://ads\\.example\\.com/.* - reject-dict",
  "kind": null,
  "pattern": null,
  "action": null,
  "target": null,
  "value": null,
  "enabled": true,
  "priority": 5,
  "note": "Ads",
  "created_at": 1798010950,
  "updated_at": 1798010950
}
```

The rule is used at once, but only while MITM is on. This also applies to plain HTTP requests.

## `PATCH /mitm/rules/{id}`

Changes a rule. Send only the fields to change. Fields with `null` stay as they are. An empty `rule` removes the line, to switch to `kind`, `pattern` and `action`.

| Status | Meaning |
| --- | --- |
| `200` | Changed. The body is the rule |
| `400` | Invalid value or ID |
| `404` | Unknown ID |

## `DELETE /mitm/rules/{id}`

Deletes a rule. The answer is `204`, `404` for an unknown ID, or `400` if the ID is not a number.
