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
    "windows-ftcp": false,
    "windows-ftcp-driver": false,
    "windows-tcp-cc-driver": false,
    "windows-windivert": false,
    "icmp-dgram": true,
    "inherited-tun-fd": false
  }
}
```

| Field | Description |
| --- | --- |
| `code` | Fixed identifier of the warning, see below |
| `severity` | Always `warning` |
| `feature` | `privileged-port`, `tproxy`, `tun`, `system-proxy`, `socket-bind`, `icmp`, `tcp-cc`, `adtp-ftcp` or `syn-bait` |
| `target` | What it concerns: `inbound:<name>`, `outbound:<name>`, `api`, `dns` or an option such as `proxy.tun` |
| `required-caps` | Linux capabilities that would solve it, or `/dev/net/tun`. Can be empty |
| `action` | What the core did, such as `remap`, `skip`, `disable`, `ignore` or `fallback-udp` |
| `from`, `to` | Value before and after. Only if something was replaced |
| `message` | Description as text |

| `code` | Meaning |
| --- | --- |
| `priv.port.remap` | A listener moved from a port below `1024` to another port |
| `priv.port.skip`, `priv.port.conflict_skip` | A listener was left out, because of `skip` or because the new port is in use by another listener |
| `priv.tproxy.skip` | A `tproxy` inbound was left out |
| `priv.tun.disable`, `priv.tun.strip_route` | TUN was turned off, or runs without its routing options |
| `priv.tun.inbound_removed`, `priv.system_proxy.inbound_removed` | TUN or the system proxy was turned off, because its inbound was left out |
| `priv.adtp_ftcp.fallback_udp`, `priv.adtp_ftcp.fallback_tcp` | A node or inbound uses `adtp-udp` or plain TCP instead |
| `priv.adtp_ftcp.fallback_tcp_blocked` | `fallback-tcp` would have sent plain text, so the node or inbound was turned off |
| `priv.adtp_ftcp.disable` | A node or inbound was turned off |
| `priv.socket_bind.ignore_interface`, `priv.socket_bind.ignore_mark` | `interface-name` or `routing-mark` is ignored |
| `priv.icmp.local`, `priv.icmp.blackhole` | ICMP is answered locally or dropped |
| `priv.tcp_cc.kernel_default` | `tcp-congestion` is ignored on this platform |
| `priv.syn_bait.unsupported` | `syn-bait` (`fail-open: false`) cannot be used on this platform or without privileges |
| `tcp_cc.not_loaded` | The eBPF congestion control, or the kernel module built in on Android, could not be loaded |

| Field in `capabilities` | Description |
| --- | --- |
| `net-bind-service`, `net-admin`, `net-raw`, `bpf` | Whether the core has this Linux capability |
| `tun-device` | Whether `/dev/net/tun` can be used |
| `linux-kernel-ebpf`, `linux-tcp-cc`, `linux-ftcp-tun` | Whether the platform supports eBPF, congestion control per connection, and the `raw` and `tun` modes of `adtp-ftcp` |
| `windows-ftcp`, `windows-ftcp-driver`, `windows-tcp-cc-driver`, `windows-windivert` | Whether this is Windows, and whether it can load the drivers for `adtp-ftcp`, `tcp-congestion` and `syn-bait` (WinDivert) |
| `icmp-dgram` | Whether ICMP works without `CAP_NET_RAW` |
| `inherited-tun-fd` | Whether the TUN device comes from the host system |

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

Tells the core that the network of the device changed, for example from Wi-Fi to mobile data. The core clears the DNS cache, reconnects to its DNS servers and drops pooled connections and UDP sessions. Open TCP connections stay. The body is empty and the answer is `204`.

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

Downloads `geoip.dat`, `geosite.dat`, `geoapp.dat` and `ASN.mmdb`, as far as their sources are set, and loads them into the rules. At least one source must be set. Connections stay open. If the new files cannot be loaded, the old ones are restored. The status codes are those of `POST /upgrade`, but it also works when the TUN device comes from the host system.

## `POST /upgrade/ui`

Downloads the dashboard as a ZIP file and replaces the dashboard directory. The status codes are those of `POST /upgrade/geo`.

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
