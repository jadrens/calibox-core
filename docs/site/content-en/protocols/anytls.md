---
title: AnyTLS
sidebar_position: 4.5
section: proxy
level: L4UT
description: Hides TLS in TLS by padding and splitting packets, with your own certificate and fallback.
---

# AnyTLS

AnyTLS is a proxy protocol on top of standard TLS. It hides the traces of TLS in TLS by shaping the traffic: it splits and pads the first packets by a set of rules, so that the packet sizes of the inner TLS handshake no longer stand out.

REALITY borrows the website of someone else. AnyTLS uses your own certificate instead, and a fallback website that you set up yourself.

It is simple to deploy. Clients can also skip certificate verification (`insecure`), so servers can use self-signed certificates, and nobody has to request and renew certificates for a large number of servers. Because it is easy to manage and reasonably well hidden, some commercial proxy providers use AnyTLS on a large scale.

> Warning: Without certificate verification, someone in the middle can pose as the server, read the proxied content, and get the password hash that is used to log in. In Calibox, the option is `disable-cert-verify`. With a self-signed certificate, also set [`pin-sha256`](/docs/config/outbounds/anytls/#tls), so that only this certificate is accepted.

## Compared with Vision and DirTLS

| | AnyTLS | Vision | DirTLS |
| --- | --- | --- | --- |
| Outer TLS | Your own certificate | Handshake borrowed from a real website | TLS of the website itself |
| Hiding TLS in TLS | Splitting and padding | Padding | There are no two layers of TLS |
| Data encrypted | Always twice | Once if the target uses TLS 1.3 | Once if the target uses TLS 1.3 |
| Connection reused after a request | Yes | No | No |

For Vision and DirTLS, see [REALITY / Vision / DirTLS](/docs/protocols/dirtls/).

## Message format

![AnyTLS authentication, frames and padding](/diagrams/en/anytls-wire.svg)

After the TLS handshake, the client sends the SHA-256 hash of the password and some padding, and goes on with its request without waiting for an answer. Everything after that is sent in frames.

## Padding rules

[`padding-scheme`](/docs/config/inbounds/anytls/) on the server sets the sizes of the first packets that a client sends, and is sent to the clients automatically. Data from the server is not padded. The default is:

```text
stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000
```

- The number of the packet is on the left. `0` is the size of the padding during authentication. The others are the sizes of the parts that a packet is split into, chosen at random from each range.
- If there is too little data, a padding frame fills the rest. `c` means to stop there if all data has been sent, without the parts after it.
- `stop=8` leaves packets from number 8 on as they are, so padding only adds traffic at the start of a connection.

With your own rules, your traffic differs from the default, which could itself become recognizable.

## Connection reuse

After a request, the connection is kept for the next one, and closed after 30 seconds without use by default. This saves new TCP and TLS handshakes, and there are fewer of them to see on the line.

UDP is sent as UDP over TCP, so TCP retransmissions affect it when packets are lost.

## Fallback

Connections with a wrong password are passed unchanged to [`fallback`](/docs/config/inbounds/anytls/), so a visitor sees the website you set up. Without it, they are closed, which can look suspicious to active probes, so setting one is recommended.

For all YAML options, see [AnyTLS inbound](/docs/config/inbounds/anytls/) and [AnyTLS outbound](/docs/config/outbounds/anytls/).
