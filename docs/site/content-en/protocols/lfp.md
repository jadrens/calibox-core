---
title: LFP
sidebar_position: 5
section: proxy
level: L3
---

# LFP

LFP is an extremely lightweight proxy protocol at L3, the network layer. It carries IP packets over a reliable byte stream and can be wrapped in another transport. It usually adds only 1 byte to each packet. Like VLESS, it only identifies the user, and leaves encryption and camouflage to the `transport` around it.

LFP was designed to resist proxy detection. Through an ordinary proxy, a website measures different delays for the TCP and TLS handshakes, and can tell from this that the visitor uses a proxy. LFP keeps the two the same.

> Note: Over a reliable transport such as TCP, LFP runs into the TCP-in-TCP problem: after packet loss, both the inner and the outer layer retransmit, so delay goes up and speed goes down. LFP keeps its [queues short](#queues) to reduce this, but cannot remove it, so it may perform poorly on links with high packet loss.

## The problem it solves

With VLESS and other L4 proxies, TCP connections end at the proxy server. A website gets its TCP acknowledgements from that server, but the answers of the TLS handshake from the real client. It therefore measures a much shorter delay with TCP than with TLS, and can tell that there is a proxy.

An LFP server only forwards IP packets. The two ends of a TCP connection are the website and the client, which sends all acknowledgements itself. Both delays are then the same.

| | TCP delay | TLS delay |
| --- | --- | --- |
| VLESS | Server ↔ website | Client ↔ server ↔ website |
| LFP | Client ↔ server ↔ website | Client ↔ server ↔ website |

### TCP fingerprint

With [TUN](/docs/config/tun/), TCP packets go through the tunnel as they are. Only addresses, ports and the maximum segment size are changed. Websites see the TCP of the operating system, with its options, windows and ECN. This also works with Fake-IP.

In these cases, the TCP/IP stack of Calibox opens a connection of its own. Its TCP fingerprint differs from that of common operating systems, but the delays still match:

- The traffic comes from a proxy inbound such as `http`, `socks5` or `mixed`.
- `linux.auto-redirect` is on, so TCP does not go through the TUN interface.
- The content of the connection is needed, for example for MITM, or if the outbound depends on a sniffed domain.
- The user has a quota, or the connection goes to a load-balancing group.

## Frames

Each frame starts with one byte:

```text
version (4 bits) | type (3 bits) | addon (1 bit)
```

The version is `1`. If `addon` is `1`, the total size of the addons follows in 2 bytes, then the addons, and only then the content. An addon consists of `id`, `length` and `value`. The first two are QUIC variable-length integers.

| Type | Direction | Content |
| --- | --- | --- |
| `0` open | Client → server | UUID, 16 bytes |
| `1` reject | Server → client | None. The reason is in an addon |
| `2` data | Both | One IP packet. Its length is in the IP header |
| `3` close | Both | None. Closes the whole tunnel |
| `4` control | Both | None, only addons |

| `id` | Addon | Value |
| --- | --- | --- |
| `1` | Padding | Any bytes |
| `3` | Reason of a rejection | Integer: `1` for an unknown user, `2` for no free address |
| `5` | MTU | Integer |
| `7` / `9` | ping / pong | Integer, which a pong repeats |
| `11` | Session ID | 16 random bytes |
| `13` | The server carries IPv6 | Empty |

A receiver skips unknown addons with an odd `id`, and disconnects if the `id` is even.

## A connection

1. The client finishes the handshake of the transport, sends the open frame and goes on with data without waiting for an answer.
2. The server checks the UUID, picks a private address for the tunnel, and replies with the MTU and whether it carries IPv6.
3. Both sides send IP packets. If nothing comes back, the client sends a ping, and connects again if that has no answer either.
4. After 5 minutes without connections in the tunnel, the client sends a close frame.

For a wrong UUID the server sends a reject frame. With REALITY that has `fallbacks`, the connection goes to the fallback instead and gets no LFP data at all. If the data is not LFP and there is no fallback, the server just disconnects.

## Addresses

All clients use the same fixed addresses, `192.0.0.2` and `fd6c:6670::2`. The server replaces them with the private address of the tunnel, and then follows `route`. The kernel does NAT for direct traffic; see [LFP inbound](/docs/config/inbounds/lfp/) for the rest. No addresses have to be assigned in the configuration, clients cannot fake a source address, and several devices can share a UUID.

A client that connects again sends the same session ID. The server keeps the address for 60 seconds, so TCP connections in the tunnel survive a lost outer connection.

## Queues

If the transport runs over TCP, queued data adds delay and makes the retransmissions of the two TCP layers interfere. LFP keeps only short queues on both sides. A packet that has waited for more than 200 ms is dropped, and TCP inside the tunnel then slows down. If the queue is full, the connection with the most waiting packets loses one.

Each connection has a queue of its own, and they take turns. The first packets of a new connection go first, so a large download does not slow down new connections. LFP never prefers handshake packets or small packets alone, because the delay of TCP would then be shorter than that of TLS.

If both ends of a connection support ECN, packets are marked once the wait stays above 20 ms, so the sender slows down before packets are lost.

By default, the outer socket holds at most 48 KiB of unsent data. `unsent-buffer` changes this.
