---
title: What Are L3 and L4UT
sidebar_label: L3 and L4UT
sidebar_position: 4.5
description: The purple label next to a proxy protocol says which traffic it can carry.
---

# What Are L3 and L4UT

The purple label next to a proxy protocol says which traffic it can carry. `L3` and `L4` are layers 3 and 4 of the network, and `U` and `T` stand for UDP and TCP.

| Label | Works at | Carries | Protocols |
| --- | --- | --- | --- |
| `L4T` | Transport layer | Only TCP | [HTTP](/docs/protocols/http/) |
| `L4UT` | Transport layer | TCP and UDP | [VLESS](/docs/protocols/vless/), [Hysteria 2](/docs/protocols/hysteria2/), [Shadowsocks](/docs/protocols/shadowsocks/), [AnyTLS](/docs/protocols/anytls/), [TUIC](/docs/protocols/tuic/), [SOCKS5](/docs/protocols/socks5/) |
| `L3` | Network layer | All IP packets, including TCP, UDP and pings | [LFP](/docs/protocols/lfp/), [WireGuard](/docs/protocols/wireguard/) |

From low to high, the levels are `L4T`, `L4UT` and `L3`. A higher level carries everything a lower one does.

## L4UT: forwarding content

An `L4UT` protocol only carries what is inside a connection. The client tells the server which address to reach, and the server connects to the website itself:

```text
app ──TCP──▶ client ══proxy protocol══▶ server ──new TCP──▶ website
```

- The app and the website are on two separate TCP connections, and each retransmits its own lost packets.
- The website sees a TCP connection from the server. It measures a shorter delay for the TCP handshake than for the TLS handshake, and may recognize the proxy from this.
- Pings cannot be carried, because they are neither TCP nor UDP.

## L3: forwarding packets

An `L3` protocol carries whole IP packets. The server forwards them like a router and does not end the connections inside:

```text
client ◀──────────── one TCP connection ────────────▶ website
   ╚═══ proxy protocol (IP packets) ═══▶ server ──▶
```

- The two ends of a TCP connection are the client and the website, so both handshakes have the same delay.
- Pings can be carried.
- Over a reliable transport such as TCP, there is a [TCP-in-TCP](/docs/protocols/lfp/) problem, so it may perform poorly on links with high packet loss.

## Which to choose

| You need | Choose |
| --- | --- |
| Everyday browsing, downloads and video | `L4UT` |
| A link with high packet loss | `L4UT` |
| Websites not to recognize the proxy by the difference in delay | `L3` |
| Pings to go through the proxy | `L3` |

## Effect on routing

If the outbound chosen by the rules has too low a level, the traffic is refused and does not move to another outbound. A ping that matches an `L4UT` outbound is dropped, for example. Pings are only matched against the rules when [`forward-icmp`](/docs/config/tun/#forward-icmp) of TUN is `route`.

A node with `allow-udp: false` only carries TCP, so its level drops to `L4T`. For the levels of all outbounds, see [Traffic levels](/docs/config/outbounds/#traffic-levels).
