---
title: Startup and Traffic Order
description: The steps of startup and reload, and what connections, packets and DNS queries go through, in order.
sidebar_label: Startup & Traffic Order
sidebar_position: 4
---

# Startup and Traffic Order

The diagrams on this page follow the order in which the code runs. Steps with a dashed border only happen when they are needed.

## Startup

![How the core starts](/diagrams/core-startup.svg)

- Step 3 needs [`persist.runtime-config`](/docs/config/config/#config-persist). Changes to DNS and `allow-lan` that no longer fit the configuration are ignored, with a warning in the log.
- For the privileges in step 4, see [Linux Capabilities](/docs/other/architecture/#linux-capabilities).
- The ports open in step 9, but the core only handles traffic from step 12 on. It never runs with only some of its parts ready.

On exit, the core closes all connections, removes its TUN and system proxy settings, and saves the traffic statistics and the Fake-IP addresses.

## Reload

`SIGHUP`, [`PUT /configs`](/docs/other/webapi/configs/) and `systemctl reload` reload in this order:

![How the configuration is reloaded](/diagrams/core-reload.svg)

A reload keeps the TUN device if its `device`, `mtu` and `addresses` did not change.

## Where Traffic Enters

![How traffic enters the core](/diagrams/packet-entry.svg)

Rules, groups and outbounds work on connections, not on single packets. The network stack first turns the IP packets of the TUN into TCP connections and UDP sessions. With `auto-redirect`, TCP does not pass through the TUN device: the firewall hands it to the core directly.

With [`enable-dns-hijack`](/docs/config/dns/), the DNS module answers traffic to port 53. It also answers queries to the DNS addresses of the TUN itself. [`forward-icmp`](/docs/config/tun/#forward-icmp) decides whether pings are dropped, answered by the core, or go to the engine like connections.

## Connections

Each TCP connection and each UDP session goes through these steps once. After that, its data is only forwarded.

![How a connection is handled](/diagrams/packet-connection.svg)

**Step 4**: The core has to read the first data of the client before it matches the rules in these cases:

- the domain from the sniffer replaces the destination;
- [`find-protocol`](/docs/config/perf/#perf-route) is `always`;
- the destination is a Fake-IP whose domain is not known.

Otherwise it only sniffs when a rule uses the protocol or the domain. See [sniffer](/docs/config/sniffer/).

**Step 5**: The core looks something up only when a connection reaches a rule that needs it:

| Rule needs | What happens |
| --- | --- |
| Process, UID, GID or mark | Lookup with eBPF, or in `/proc` |
| GeoIP, GeoSite or ASN data | Loaded from the file, once |
| Protocol, or a domain from the sniffer | Detected from the first data of the client |
| IP of a domain | DNS query, up to 5 s |

[`perf.route`](/docs/config/perf/#perf-route) changes this. A connection that matches no rule is closed. The modes `global` and `direct` skip this step.

**Forwarding**: On Linux, the kernel forwards plain `DIRECT` TCP and suitable DirTLS connections with `splice(2)`, so the data never enters the memory of the core. This does not apply to users with a traffic limit.

## DNS Queries

![How a DNS query is answered](/diagrams/packet-dns.svg)

- `redir-host` mode skips step 3.
- Without `ns`, the system resolver is asked instead of steps 5 and 6.
- The diagram shows A and AAAA queries. In `fake-ip` mode, other types only go to `ns` if the name is in `fake-ip-filter`. Otherwise the answer is empty.

For the whole path in both modes, see [DNS modes](/docs/config/dns/modes/).
