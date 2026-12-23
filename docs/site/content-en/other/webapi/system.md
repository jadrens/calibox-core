---
title: System and updates API
sidebar_label: System & updates
sidebar_position: 3.1
description: Version, warnings, restart, network changes, updates and dashboard files.
tag: API
---

# System and updates API

The Clash API has no `/warnings` and `/network/changed`.

## `GET /`

Returns a fixed greeting, used by clients to detect the API.

```json
{ "hello": "clash" }
```

## `GET /version`

```json
{ "version": "calibox-core 0.1.0", "premium": false, "meta": true }
```

`premium` and `meta` are fixed values for Clash clients.

## `GET /warnings`

Lists functions that were turned off or changed because the core lacks a privilege; see [`on-unprivileged`](/docs/config/config/#config-on-unprivileged). `tcp_cc.not_loaded` means that the [eBPF congestion control](/docs/config/outbounds/direct/#tcp-congestion) could not be loaded, for the reason in `message`.

```json
{
  "warnings": [
    {
      "code": "priv.port.remap",
      "severity": "warning",
      "feature": "privileged-port",
      "target": "inbound:web",
      "required-caps": ["CAP_NET_BIND_SERVICE"],
      "action": "remap",
      "from": "127.0.0.1:443",
      "to": "127.0.0.1:28443",
      "message": "inbound 'web' remapped from privileged port 127.0.0.1:443 to 127.0.0.1:28443"
    }
  ],
  "capabilities": {
    "net-bind-service": false,
    "net-admin": false,
    "net-raw": false,
    "bpf": false,
    "tun-device": true,
    "linux-kernel-ebpf": true,
    "linux-tcp-cc": true,
    "linux-ftcp-tun": true,
    "icmp-dgram": true,
    "inherited-tun-fd": false
  }
}
```

| Field | Description |
| --- | --- |
| `code` | Fixed identifier of the warning |
| `severity` | Always `warning` |
| `feature`, `target` | The function, and the inbound or node it concerns |
| `required-caps` | Linux capabilities that would solve it |
| `action` | What the core did |
| `from`, `to` | Value before and after. Only if something was replaced |
| `capabilities` | What the core may do on this system |

## `POST /restart`

Checks the configuration file and restarts the core. The body is empty.

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/restart
```

| Status | Meaning |
| --- | --- |
| `204` | The restart begins shortly after the answer |
| `400` | The configuration is invalid or the body is not empty. The core keeps running |

All connections and streams close. The process replaces itself and keeps its process ID. On Windows, and when the TUN device comes from the host system, the core only reloads the configuration. Runtime changes that were not [saved](/docs/other/webapi/configs/#get-configs-overrides) are lost.

## `POST /network/changed`

Tells the core that the network of the device changed, for example from Wi-Fi to mobile data. The core clears the DNS cache, reconnects to its DNS servers and drops pooled connections, UDP sessions and ICMP sessions. Open TCP connections stay. The body is empty and the answer is `204`.

## `POST /upgrade`

Downloads a new core, checks it and replaces the program file. The source is set in [`config.updates`](/docs/config/config/#config-updates). The body is empty.

| Status | Meaning |
| --- | --- |
| `204` | Updated, or already up to date |
| `400` | The body is not empty |
| `500` | The download or the check failed. The old file stays |
| `501` | No update source is set, or the TUN device comes from the host system |

The new file must fit the platform and accept the current configuration. If the file changed, the core restarts as with `POST /restart`.

## `POST /upgrade/geo`

Downloads `geoip.dat`, `geosite.dat` and `ASN.mmdb`, as far as their sources are set, and loads them into the rules. At least one source must be set. Connections stay open. If the new files cannot be loaded, the old ones are restored. The status codes are those of `POST /upgrade`.

## `POST /upgrade/ui`

Downloads the dashboard as a ZIP file and replaces the dashboard directory. The status codes are those of `POST /upgrade`.

## `GET /ui`

Redirects to `/ui/` with `308`. The `/ui` paths need no secret. They serve the directory set in [`ui`](/docs/config/api/), or `ui` in the `data-dir` if that directory exists or an update source for the dashboard is set. Otherwise they do not exist.

## `GET /ui/`

Returns `index.html` of the dashboard.

## `GET /ui/{*path}`

Returns a file of the dashboard. A path without a file extension that does not exist returns `index.html`, so that links into the dashboard work.

| Status | Meaning |
| --- | --- |
| `200` | The file |
| `400` | The path contains `..` |
| `404` | No such file. The body is empty |
| `413` | The file is larger than 32 MiB |
