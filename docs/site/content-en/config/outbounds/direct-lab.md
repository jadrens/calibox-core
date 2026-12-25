---
title: Direct Lab outbound
sidebar_label: Direct Lab
sidebar_position: 15.011
description: Direct connections that change how the first packets look, to avoid DPI.
tag: outbounds
---

# Direct Lab outbound

```yaml typical
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split:       # Split the ClientHello into several TLS records
      enable: true

route:
  - DOMAIN-SUFFIX,blocked.example,LAB   # Domains that use this outbound
  - MATCH,DIRECT
```

```yaml full
outbounds:
  - name: LAB                                   # Unique name. Required
    type: direct-lab                            # Required
    <!-- quote: yaml-bind -->
    # enable-tfo: false                         # TCP Fast Open, not with syn-bait. Default: false
    <!-- quote: yaml-happy-eyeballs -->
    tls-record-clienthello-split:               # Several TLS records
      enable: true                              # Default: false
      # position: sni-mid                       # Position or list of them. Default: sni-mid
      # heterogeneous-version: false            # Different version in the record headers. Default: false
      # split-write: true                       # Send each record on its own. Default: true
      # write-delay-ms: 0                       # Pause between records, 0-500. Default: 0
    # tcp-split:                                # Several TCP segments. true | false | object. Default: false
    #   enable: true                            # Default: true
    #   position: sni-mid                       # Position or list of them. Default: sni-mid
    #   write-delay-ms: 0                       # Pause between segments, 0-500. Default: 0
    # tcp-oob:                                  # One urgent byte. true | false | object. Default: false
    #   enable: true                            # Default: true
    #   position: 1                             # One position. Default: 1
    #   byte: 97                                # Its value, 0-255. Default: 97
    # http-host-evasion:                        # Rewrites plaintext HTTP requests. Default: none
    #   enable: true                            # Default: true
    #   mode: host-tab                          # See the table below. Required
    #   decoy-host: example.com                 # For absolute-uri-decoy. Default: example.com
    # http-crlf-prefix: false                   # Empty line before an HTTP request. Default: false
    # quic-crypto-split:                        # Not with quic-crypto-bogus-frame
    #   enable: false                           # Default: false
    #   position: sni-mid                       # Position or list of them. Default: sni-mid
    #   leading-padding: 0                      # Bytes, 0-512. Default: 0
    # quic-crypto-bogus-frame:                  # true | false | object. Default: false
    #   enable: true                            # Default: true
    #   offset: 4096                            # 1-65535. Default: 4096
    #   length: 32                              # 1-256. Default: 32
    #   padding: 16                             # 0-256. Default: 16
    # prefer-quic:                              # Let clients use HTTP/3. true | false | object. Default: false
    #   enable: true                            # Default: true
    #   tcp-delay-ms: 200                       # Head start of QUIC, 0-2000. Default: 200
    # syn-bait:                                 # Linux and Windows, needs privileges. true | false | object. Default: false
    #   enable: true                            # Default: true
    #   payload: tls                            # tls | random | hex:<digits>. Default: tls
    #   length: 32                              # For tls and random, 1-64. Default: 32
    #   fail-open: false                        # Connect without it if it cannot be used. Default: false
    #   # ebpf-iface: eth0                      # Linux only. Default: interface of the connection
    #   # ebpf-object: ./syn_bait.o             # Linux only. Default: the built-in one

    # tcp-congestion:                       # Default: the OS setting
    #   <!-- quote: yaml-tcp-congestion -->

route:
  - DOMAIN-SUFFIX,blocked.example,LAB           # Use it for these domains
  - MATCH,DIRECT                                # Everything else
```

An experimental direct connection for networks that block sites by reading the first packets (DPI). It connects to the target itself, like [`direct`](/docs/config/outbounds/direct/), but changes how the first message of a connection is sent. No proxy server is involved, so it does not help if the IP address itself is blocked.

All options are off by default. Without any, it behaves like `direct`. Turn on one at a time: which ones help depends on the network, and [some web servers refuse changed requests](#compatibility).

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

**`http-host-evasion`**: [`object`](#http-host-evasion)

Rewrites the host in plaintext HTTP requests.

**`http-crlf-prefix`**: `boolean`

Whether to send an empty line before a plaintext HTTP request. Default value is `false`.

**`syn-bait`**: `boolean` | [`object`](#syn-bait)

Adds data to the TCP SYN packet. Default value is `false`. Linux and Windows only.

**`quic-crypto-split`**, **`quic-crypto-bogus-frame`**

Change QUIC Initial packets, see [QUIC](#quic).

**`prefer-quic`**: `boolean` | [`object`](#prefer-quic)

Lets browsers and apps connect with QUIC instead of TCP where the site supports it. Default value is `false`.

## Compatibility

TLS and QUIC detect changes to their messages, so the options only change how a message is divided and sent, not what it says. HTTP requests are really changed. The table shows the result with curl, OpenSSL and the QUIC server of calibox.

| Option | Connection works |
| --- | --- |
| `tls-record-clienthello-split`, `tcp-split`, `tcp-oob` | Yes, TLS 1.2 and 1.3 |
| `quic-crypto-split`, `quic-crypto-bogus-frame` | Yes, also for the Hysteria 2 outbound of calibox |
| `http-host-evasion`, `http-crlf-prefix` | Depends on the web server |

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

Adds data to the TCP SYN packet. Servers normally ignore data in a SYN packet, while a DPI may take it for the start of the connection. It cannot be combined with `enable-tfo`.

- Linux: uses an eBPF program and needs `CAP_BPF` and `CAP_NET_ADMIN`. The program is loaded when it is first needed and removed on exit. It works on Ethernet and Wi-Fi interfaces, and has no effect on interfaces without Ethernet headers, such as TUN or PPP.
- Windows: uses [WinDivert](/docs/protocols/adtp/#windows-driver) and needs administrator rights, with `WinDivert.dll` and `WinDivert64.sys` in the directory of `calibox-core.exe`. It intercepts only the outbound SYN packet of that connection and closes as soon as the handshake finishes, fails, times out or is cancelled, leaving other traffic untouched.

**`enable`**: `boolean`

Default value is `true` if the object is given.

**`payload`**: `string`

The data to add. `tls` looks like the start of a ClientHello, `random` is random, and `hex:<digits>` is your own data of 1 to 64 bytes. Default value is `tls`.

**`length`**: `integer`

The number of bytes for `tls` and `random`. Default value is `32`. The valid range is `1–64`.

**`fail-open`**: `boolean`

Whether to connect without the data if it cannot be used. Default value is `false`, which makes the connection fail.

**`ebpf-iface`**: `string`

Linux only. The interface to attach the program to. If not specified, it is the interface that the connection uses.

**`ebpf-object`**: `string`

Linux only. The path of another eBPF object file. If not specified, the built-in one is used.

## QUIC

```yaml
quic-crypto-split:
  enable: true
  position: sni-mid
  leading-padding: 0
quic-crypto-bogus-frame: false
```

These options change QUIC v1 and v2 Initial packets, which carry the ClientHello. Other UDP traffic is not changed. An object without `enable` turns the option on, except for `quic-crypto-split`.

The ClientHello of clients with post-quantum key exchange does not fit into one packet. The split is inside the host name only if the first packet contains everything from the start of the ClientHello to the host name.

**`quic-crypto-split`**: `object`

Splits the ClientHello into several CRYPTO frames within the packet. `position` is [where to split](#split-positions), by default `sni-mid`. `leading-padding` is the number of padding bytes before them, by default `0`, up to `512`. It needs `enable: true`, and cannot be combined with `quic-crypto-bogus-frame`.

**`quic-crypto-bogus-frame`**: `boolean` | `object`

Adds a CRYPTO frame of zeros far behind the ClientHello. `offset` is its position in the stream, by default `4096`, within `1–65535`. `length` is its size, by default `32`, within `1–256`. `padding` is the number of padding bytes after it, by default `16`, up to `256`.

## `prefer-quic`

```yaml
prefer-quic:
  enable: true
  tcp-delay-ms: 200
```

The client decides between TCP and QUIC. This option tells it before the connection that a site accepts HTTP/3, with the HTTPS record in DNS:

1. A client asks for the HTTPS record of a domain that the rules send to this outbound.
2. calibox tries an HTTP/3 handshake with the site through this outbound, with its QUIC options.
3. If it succeeds, the answer contains `h3`. If the site has an HTTPS record of its own, that one is used.
4. TCP connections to port 443 of the site start later, so that QUIC is ready first. If QUIC fails, the client uses TCP.

The result is used for 10 minutes and then checked again in the background. A failure is used for 2 minutes. The first answer for a new site often comes before the result, so its first connection can still use TCP.

It has no effect on:

- Programs that do not ask for HTTPS records, or that do not support HTTP/3. Chrome does both.
- Clients that do not use the DNS of calibox, for example with Secure DNS in the browser.
- Domains whose outbound depends on more than the domain, such as the process or the address. Such rules are skipped here.
- Hosts that [`mitm`](/docs/config/mitm/) decrypts, because it cannot read QUIC.
- An outbound that is only used as a `dialer-proxy`.

Rules that reject UDP port 443 still apply. Remove them for these domains, because clients otherwise try QUIC first and lose up to a few seconds before they use TCP.

**`tcp-delay-ms`**: `integer`

How many milliseconds later TCP connections start, `0–2000`. Default value is `200`. It only applies to sites that a client was told about in the last 5 minutes, but then to every program that connects to them.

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
