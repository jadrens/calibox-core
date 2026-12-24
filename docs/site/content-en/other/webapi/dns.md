---
title: DNS and cache API
sidebar_label: DNS & cache
sidebar_position: 3.06
description: Query the built-in DNS and clear its caches.
tag: API
---

# DNS and cache API

## `GET /dns/query`

Resolves a name with the built-in DNS and returns the answer as JSON.

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" 'http://127.0.0.1:19090/dns/query?name=www.example.com&type=A'
```

| Query | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | Required | Domain name |
| `type` | string | `A` | Record type as a name or number, such as `AAAA` or `28` |

```json
{
  "Status": 0,
  "TC": false,
  "RD": true,
  "RA": true,
  "AD": false,
  "CD": false,
  "Question": [{ "name": "www.example.com.", "type": 1 }],
  "Answer": [{ "name": "www.example.com.", "type": 1, "TTL": 60, "data": "198.19.40.119" }]
}
```

| Field | Description |
| --- | --- |
| `Status` | DNS response code: `0` for success, `2` for a failed lookup, `3` for a name that does not exist |
| `TC`, `RD`, `RA`, `AD`, `CD` | Flags of the DNS message |
| `Question` | The question, with `type` as a number |
| `Answer`, `Authority`, `Additional` | Records with the same fields: name, type as a number, `TTL` in seconds, and content. An empty section is left out |

In `fake-ip` mode the answer is a Fake-IP, as in the example. With `dns.enable: false`, it is a real address, looked up with `ns`.

| Status | Meaning |
| --- | --- |
| `200` | Any DNS result, including a failed lookup: `Status` is `2` if no server in `ns` answered |
| `400` | Missing `name`, or invalid name or type |

## `POST /cache/dns/flush`

Clears cached DNS answers. Fake-IP addresses stay valid. The answer is `204`.

## `POST /cache/fakeip/flush`

Forgets which domain belongs to which Fake-IP, and which domain each real address was given for. Apps that still hold an old Fake-IP must resolve the name again. Released addresses are not given to another domain until they expire.

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/cache/fakeip/flush
```

| Status | Meaning |
| --- | --- |
| `204` | Cleared |
| `501` | DNS is disabled |
