---
title: WireGuard
sidebar_position: 6
section: proxy
level: L3
description: A simple and fast L3 VPN protocol, good for connecting networks but not for passing censorship.
---

# WireGuard

WireGuard is a simple and fast L3 VPN protocol. It sends encrypted IP packets over UDP. Each end has a key pair, and they connect once each knows the public key of the other, without certificates or accounts.

It was designed for security and speed, not to stay hidden. Its header and the size of its handshake packets are fixed, so it is easy to recognize, and not suited to passing censorship on its own. It is commonly used to:

- Reach your home or company network from outside.
- Connect servers, or use a provider that only offers WireGuard.
- Run inside another proxy protocol with `dialer-proxy`.

## In Calibox

- The inbound and the outbound run in user space. They need no root, create no network interface and change no system route.
- Any WireGuard client can connect to the inbound, such as the official app on a phone. Its traffic goes through `dns` and `route` like any other.
- WireGuard only carries IP packets, so the server cannot resolve domains for the client. `dns` of the outbound sets the DNS servers to ask through the tunnel.

> Warning: If a connection opens but no data arrives, the packets are usually too large. Lower `mtu`, especially with `dialer-proxy`.

## Compared with LFP

Both are `L3` protocols and carry pings. [LFP](/docs/protocols/lfp/) does not encrypt by itself and leaves encryption and disguise to its wrapper protocol. WireGuard has its own encryption, but no disguise.

For all YAML options, see [WireGuard inbound](/docs/config/inbounds/wireguard/) and [WireGuard outbound](/docs/config/outbounds/wireguard/).
