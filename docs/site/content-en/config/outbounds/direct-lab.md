---
title: Direct Lab outbound
sidebar_label: Direct Lab
sidebar_position: 15.011
description: Direct connections that change how the first packets look, to avoid DPI.
tag: outbounds
---

# Direct Lab outbound

```yaml
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split:
      enable: true
      position: [sub-header, sni-mid]
      heterogeneous-version: false
      split-write: true
      write-delay-ms: 0
    tcp-split:
      position: sni-mid
      write-delay-ms: 0
    # tcp-oob:
    #   position: 1
    #   byte: 97
    # http-host-evasion:
    #   mode: host-tab
    #   decoy-host: example.com
    # http-crlf-prefix: false
    # quic-crypto-split:
    #   enable: true
    #   position: sni-mid
    #   leading-padding: 0
    # quic-crypto-bogus-frame:  # not together with quic-crypto-split
    #   offset: 4096
    #   length: 32
    #   padding: 16
    # syn-bait:                 # Linux, needs privileges
    #   payload: tls
    #   length: 32
    #   fail-open: false

route:
  - DOMAIN-SUFFIX,blocked.example,LAB
  - MATCH,DIRECT
```

An experimental direct connection for networks that block sites by reading the first packets (DPI). It connects to the target itself, like [`direct`](/docs/config/outbounds/direct/), but changes how the first message of a connection is sent. No proxy server is involved, so it does not help if the IP address itself is blocked.

All options are off by default. Without any, it behaves like `direct`. Turn on one at a time: which ones help depends on the network, and [some stop connections from working](#compatibility).

Only the first message is changed: the TLS ClientHello, the headers of the first plaintext HTTP/1.x request (up to 16 KiB), the first data of other TCP connections, or QUIC Initial packets. Everything after it is forwarded as it is.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `direct-lab`.

**`interface-name`**, **`bind-address`**, **`routing-mark`**, **`enable-tfo`**, **`happy-eyeballs`**, **`tcp-congestion`**

The same as on a [`direct`](/docs/config/outbounds/direct/) outbound. `enable-tfo` cannot be combined with `syn-bait`. `dialer-proxy` is not possible.

**`tls-record-clienthello-split`**: [`object`](#tls-record-clienthello-split)

Splits the TLS ClientHello into several TLS records.

**`tcp-split`**: `boolean` | [`object`](#tcp-split)

Sends the first message in several TCP segments. Default value is `false`.

**`tcp-oob`**: `boolean` | [`object`](#tcp-oob)

Inserts one byte of TCP urgent data into the first message. Default value is `false`.

**`tls-server-name`**: [`object`](#tls-server-name)

Changes the server name in the TLS ClientHello. It [breaks TLS](#compatibility).

**`http-host-evasion`**: [`object`](#http-host-evasion)

Rewrites the host in plaintext HTTP requests.

**`http-crlf-prefix`**: `boolean`

Whether to send an empty line before a plaintext HTTP request. Default value is `false`.

**`syn-bait`**: `boolean` | [`object`](#syn-bait)

Adds data to the TCP SYN packet. Default value is `false`. Linux only.

**`quic-crypto-split`**, **`quic-crypto-bogus-frame`**, **`quic-reserved-bits`**, **`quic-ack-prefix`**, **`quic-dualsni`**, **`quic-sni-punycode-hex`**

Change QUIC Initial packets, see [QUIC](#quic).

## Compatibility

TLS and QUIC detect changes to their messages. Some options change more than a server that follows the standard accepts, and then every TLS or QUIC connection through the outbound fails. The table shows the result with curl, OpenSSL and the QUIC server of calibox.

| Option | Connection works |
| --- | --- |
| `tls-record-clienthello-split` | Yes, TLS 1.2 and 1.3 |
| `tcp-split` | Yes, TLS 1.2 and 1.3 |
| `tcp-oob` | Yes, TLS 1.2 and 1.3 |
| `http-host-evasion`, `http-crlf-prefix` | Depends on the web server |
| `tls-server-name` | No. Both ends verify the ClientHello, so the handshake fails |
| `quic-crypto-split`, `quic-crypto-bogus-frame` | Yes, except with [some clients](#quic) |
| `quic-reserved-bits` | Only `00`. Servers must refuse other values |
| `quic-ack-prefix` | No. It acknowledges a packet that the server never sent |
| `quic-dualsni`, `quic-sni-punycode-hex` | No. They change the ClientHello, like `tls-server-name` |

The options in the table that fail are only useful for experiments with a server that accepts them.

## Split positions

`position` says where to cut the message. It is one position or a list of up to 16. `tcp-oob` accepts only one. A position that does not exist in the message is ignored.

| Position | Cuts at | Used for |
| --- | --- | --- |
| `1`–`16383` | This many bytes from the start | All |
| `mid` | The middle of the message | All |
| `random` | A random place, inside the host name if there is one | All |
| `sni-start` | The start of the host name | TLS, QUIC, HTTP |
| `sni-mid` | The middle of the host name, or of the message if it has none | TLS, QUIC, HTTP |
| `midsld` | The middle of the second-level domain, `example` in `www.example.com` | TLS, QUIC, HTTP |
| `sni+N`, `sni-N` | `N` bytes after or before the start of the host name | TLS, QUIC, HTTP |
| `sub-header` | After the first 2 bytes of the handshake message | TLS, QUIC |
| `extensions` | Before the length of the TLS extensions | TLS, QUIC |
| `extensions-len` | Between the 2 bytes of that length | TLS, QUIC |
| `extensions+N`, `extensions-N` | `N` bytes after or before `extensions` | TLS, QUIC |

The host name is the SNI in TLS and QUIC, and the `Host` header in HTTP. `host-start` and `host-mid` mean the same as `sni-start` and `sni-mid`.

## `tls-record-clienthello-split`

```yaml
tls-record-clienthello-split:
  enable: true
  position: sni-mid
  heterogeneous-version: false
  split-write: true
  write-delay-ms: 0
```

Splits the ClientHello into several TLS records. Each record is valid, and the server joins them again.

**`enable`**: `boolean`

Default value is `false`. Unlike the other options, it has to be set to `true` even if other fields are given.

**`position`**: `integer` | `string` | `list`

[Where to split](#split-positions). Default value is `sni-mid`. Numbers count from the start of the handshake message, after the 5-byte record header.

**`heterogeneous-version`**: `boolean`

Whether to write TLS 1.2 in the header of the first record and TLS 1.0 in the others. Default value is `false`. Servers ignore this version.

**`split-write`**: `boolean`

Whether to send each record on its own instead of all together. Default value is `true`.

**`write-delay-ms`**: `integer`

The pause between two records, in milliseconds. Default value is `0`. The valid range is `0–500`. Used only with `split-write`.

## `tcp-split`

```yaml
tcp-split:
  enable: true
  position: sni-mid
  write-delay-ms: 0
```

Sends the first message in several parts with `TCP_NODELAY`, so that each part usually becomes a TCP segment of its own. It runs after `tls-record-clienthello-split`, and both can be used together.

**`enable`**: `boolean`

Default value is `true` if the object is given.

**`position`**: `integer` | `string` | `list`

[Where to split](#split-positions). Default value is `sni-mid`. Numbers count from the first byte that is sent.

**`write-delay-ms`**: `integer`

The pause between two parts, in milliseconds. Default value is `0`. The valid range is `0–500`.

## `tcp-oob`

```yaml
tcp-oob:
  enable: true
  position: 1
  byte: 97
```

Sends one extra byte as TCP urgent data (`MSG_OOB`) within the first message. Servers normally leave urgent data out of the stream, while a DPI may read it as part of the message. Not available on Windows, where it is skipped.

**`enable`**: `boolean`

Default value is `true` if the object is given.

**`position`**: `integer` | `string`

[Where to insert](#split-positions) the byte. Default value is `1`.

**`byte`**: `integer`

The value of the byte. Default value is `97`, the letter `a`. The valid range is `0–255`.

## `tls-server-name`

```yaml
tls-server-name:
  enable: true
  type: append-point
```

Changes the SNI in the ClientHello. TLS handshakes [fail with it](#compatibility).

**`enable`**: `boolean`

Default value is `true` if the object is given.

**`type`**: `string`

Required if enabled. `append-point` adds a `.` to the end of the name, and `remove` removes the SNI.

## `http-host-evasion`

```yaml
http-host-evasion:
  enable: true
  mode: host-tab
  decoy-host: example.com
```

Rewrites the first plaintext HTTP/1.x request of a connection. HTTPS is not affected.

**`enable`**: `boolean`

Default value is `true` if the object is given.

**`mode`**: `string`

Required if enabled. For `GET /p HTTP/1.1` with `Host: site.example`, the server receives:

| `mode` | Request line | `Host` header |
| --- | --- | --- |
| `absolute-uri-decoy` | `GET http://site.example/p HTTP/1.1` | `Host: example.com` |
| `absolute-uri-empty` | `GET http://site.example/p HTTP/1.1` | `Host:` |
| `http10-absolute` | `GET http://site.example/p HTTP/1.0` | None |
| `host-tab` | Unchanged | Tabs instead of spaces around the name |
| `lf-only` | Unchanged | Unchanged, but header lines end with LF instead of CRLF |

**`decoy-host`**: `string`

The name in the `Host` header with `absolute-uri-decoy`. Default value is `example.com`.

## `syn-bait`

```yaml
syn-bait:
  enable: true
  payload: tls
  length: 32
  fail-open: false
  # ebpf-iface: eth0
  # ebpf-object: ./syn_bait.o
```

Adds data to the TCP SYN packet with an eBPF program. Servers normally ignore data in a SYN packet, while a DPI may take it for the start of the connection.

It needs Linux with `CAP_BPF` and `CAP_NET_ADMIN`, and cannot be combined with `enable-tfo`. The program is loaded when it is first needed and removed on exit. It works on Ethernet and Wi-Fi interfaces, and has no effect on interfaces without Ethernet headers, such as TUN or PPP.

**`enable`**: `boolean`

Default value is `true` if the object is given.

**`payload`**: `string`

The data to add. `tls` looks like the start of a ClientHello, `random` is random, and `hex:<digits>` is your own data of 1 to 64 bytes. Default value is `tls`.

**`length`**: `integer`

The number of bytes for `tls` and `random`. Default value is `32`. The valid range is `1–64`.

**`fail-open`**: `boolean`

Whether to connect without the data if the program cannot be used. Default value is `false`, which makes the connection fail.

**`ebpf-iface`**: `string`

The interface to attach the program to. If not specified, it is the interface that the connection uses.

**`ebpf-object`**: `string`

The path of another eBPF object file. If not specified, the built-in one is used.

## QUIC

```yaml
quic-crypto-split:
  enable: true
  position: sni-mid
  leading-padding: 0
quic-crypto-bogus-frame: false
```

These options change QUIC v1 and v2 Initial packets, which carry the ClientHello. Other UDP traffic is not changed. An object without `enable` turns the option on, except for `quic-crypto-split`.

The ClientHello of clients with post-quantum key exchange does not fit into one packet. If a client sends pieces that do not follow each other in one packet, all QUIC options except `quic-reserved-bits` lose data and the connection fails. This is the case for the Hysteria 2 outbound of calibox. If the host name is in the second packet, the split is not inside it.

**`quic-crypto-split`**: `object`

Splits the ClientHello into several CRYPTO frames within the packet. `position` is [where to split](#split-positions), by default `sni-mid`. `leading-padding` is the number of padding bytes before them, by default `0`, up to `512`. It needs `enable: true`, and cannot be combined with `quic-crypto-bogus-frame`.

**`quic-crypto-bogus-frame`**: `boolean` | `object`

Adds a CRYPTO frame of zeros far behind the ClientHello. `offset` is its position in the stream, by default `4096`, within `1–65535`. `length` is its size, by default `32`, within `1–256`. `padding` is the number of padding bytes after it, by default `16`, up to `256`.

**`quic-reserved-bits`**: `string`

Sets the two reserved bits in the packet header: `"00"`, `"01"`, `"10"` or `"11"`. Write it in quotes. [Servers refuse](#compatibility) everything except `"00"`.

**`quic-ack-prefix`**: `boolean` | `object`

Puts an ACK frame at the start of the packet. `largest-acked` is the packet number it acknowledges, by default `10000000`. [Connections fail](#compatibility) with it.

**`quic-dualsni`**: `boolean` | `object`

Removes the SNI from the ClientHello and adds a second ClientHello that has only the SNI. `leading-padding`, by default `12`, and `gap`, by default `10`, are the padding before and between them, up to `256`. [Connections fail](#compatibility) with it.

**`quic-sni-punycode-hex`**: `boolean`

Writes the SNI as `xn--` and its hexadecimal form. With `quic-dualsni`, this applies to the second ClientHello. [Connections fail](#compatibility) with it.

## With a proxy server

Other outbounds can connect through a `direct-lab` outbound with `dialer-proxy`. The options then apply to the connection to the proxy server, for example to its TLS handshake:

```yaml
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split: { enable: true }
  - name: proxy
    type: https
    server: proxy.example.org
    port: 443
    dialer-proxy: LAB
```

To change DNS queries, see [`lab://`](/docs/config/dns/#lab).
