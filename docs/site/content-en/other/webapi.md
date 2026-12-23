---
title: WebAPI
sidebar_position: 3
---

# WebAPI

WebAPI controls the running core over HTTP and WebSocket. It works with clients made for the Clash API and adds endpoints of its own. Turn it on in [`api`](/docs/config/api/):

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<api-secret>'
```

```sh
export CALIBOX_SECRET='<api-secret>'
curl -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/version
curl -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/proxies
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"name":"DIRECT"}' http://127.0.0.1:19090/proxies/default
```

These commands show the version, list the nodes and groups, and switch the group `default` to `DIRECT`.

## Endpoints

| Page | Content |
| --- | --- |
| [Requests and authentication](/docs/other/webapi/requests/) | Base URL, secret, bodies, status codes |
| [Configuration](/docs/other/webapi/configs/) | `/configs`, saved changes, Allow LAN |
| [Proxies and groups](/docs/other/webapi/proxies/) | `/proxies`, `/group`, `/dialers`, delay tests |
| [Connections and stats](/docs/other/webapi/connections/) | `/connections`, `/stats`, `/users` |
| [Streams](/docs/other/webapi/streams/) | `/traffic`, `/logs`, `/memory` |
| [DNS and cache](/docs/other/webapi/dns/) | `/dns/query`, `/cache` |
| [Route rules](/docs/other/webapi/rules/) | `/rules`, `/route` |
| [MITM](/docs/other/webapi/mitm/) | `/mitm` |
| [Capture](/docs/other/webapi/capture/) | `/capture` |
| [System and updates](/docs/other/webapi/system/) | `/version`, `/warnings`, `/restart`, `/network/changed`, `/upgrade`, `/ui` |

## Data files

The core stores data set through the API in SQLite files in [`data-dir`](/docs/config/config/).

| File | Content |
| --- | --- |
| `select.db` | Selected group members and dialers |
| `config.db` | Changes made with `PATCH /configs` |
| `history.db` | Delay test history, with `config.persist.test-history` |
| `stat.db` | Traffic totals, with `stats.persist` |
| `fakeip.db` | Fake-IP addresses kept across restarts |
| `route.db` | Dynamic route rules |
| `mitm.db` | MITM hosts and rewrite rules |
| `cert.db` | Generated MITM CA with its private key |
| `capture.db` | Captured requests |
