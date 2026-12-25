---
title: sniffer
sidebar_position: 11
---

# sniffer

```yaml typical
sniffer:
  enable: true   # Read the domain from the first packets
```

```yaml full
sniffer:
  enable: true                             # Read domains from the first packets. Default: false
  # enable-override-destination: true      # Connect to the domain found, not to the IP. Default: true
  # enable-parse-pure-ip: true             # Sniff connections to an IP without a known domain. Default: true
  # enable-force-dns-mapping: true         # Sniff even if the built-in DNS knows the domain. Default: true
  # timeout: 100                           # Milliseconds to wait for data, 1-10000. Default: 100
  # sniff:                                 # Only the protocols listed here. Default: these three
  #   http:
  #     ports: [80, '8080-8880']           # Default: [80, '8080-8880']
  #     enable-override-destination: true  # Default: same as above
  #   tls:
  #     ports: [443, 8443]                 # Default: [443, 8443]
  #     enable-override-destination: true  # Default: same as above
  #   quic:
  #     ports: [443, 8443]                 # Default: [443, 8443]
  #     enable-override-destination: true  # Default: same as above
  # force-domain: ['+.example.org']        # Always sniff these domains. Default: []
  # skip-domain: ['*.push.example.com']    # Never sniff or use these domains. Default: []
  # skip-src-address: ['192.0.2.3/32']     # Clients that are not sniffed. Default: []
  # skip-dst-address: ['198.51.100.4/32']  # Destinations that are not sniffed. Default: []
```

Reads the domain name from the first packets of a TCP or UDP flow. The sources are the HTTP `Host` header, the TLS SNI and the QUIC Initial SNI. The domain is used for routing and can also replace the destination.

**`enable`**: `boolean`

Whether to enable sniffing. Default value is `false`. It can be changed at runtime with `PATCH /configs` (`sniffing`).

**`enable-parse-pure-ip`**: `boolean`

Whether to sniff connections whose destination is an IP address. Default value is `true`.

**`enable-force-dns-mapping`**: `boolean`

Whether to sniff connections whose domain was already restored from a Fake-IP, or from a real address that the built-in DNS gave the app. Default value is `true`.

**`enable-override-destination`**: `boolean`

Whether to replace the outbound destination with the sniffed domain. Default value is `true`.

- `true`: the first data of every sniffed connection is read before the rules are checked, because it decides where to connect to.
- `false`: the domain is only used by rules, so it is read when a connection reaches a rule that needs it. A connection decided by an earlier rule does not wait, and has no sniffed domain in the web UI. [`perf.route.find-protocol: always`](/docs/config/perf/#perf-route) reads it every time.

**`timeout`**: `integer`

The total time allowed for sniffing the initial packets, in milliseconds. Default value is `100`. The valid range is `1–10000`.

**`sniff`**: `{ http?, tls?, quic? }`

The protocols to sniff. Optional. If not specified, the defaults below are used. If specified, only the listed protocols with non-empty `ports` are sniffed.

**`force-domain`**: `list of strings`

Domains that are always sniffed, whatever `enable-parse-pure-ip` and `enable-force-dns-mapping` are. This includes connections for which the app itself sent the domain, for example through SOCKS5; these are not sniffed otherwise. The ports and the `skip-*` options still apply. Default value is `[]`. Supports exact names, `*.` and `+.` patterns.

**`skip-domain`**: `list of strings`

Domains excluded from sniffing. If the sniffer finds one of them, the result is not used. Default value is `[]`. The patterns are the same.

**`skip-src-address` / `skip-dst-address`**: `list of strings`

Source or destination IPs and CIDRs excluded from sniffing. Default value is `[]`.

### `sniffer.sniff`

```yaml
sniffer:
  sniff:
    tls:
      ports: [443, 8443]
      enable-override-destination: true
```

**`ports`**: `list of integers or strings`

The ports to sniff. Each item is an integer or a range written as `'start-end'`. Ports must be in `1–65535`.

**`enable-override-destination`**: `boolean`

Overrides the top-level setting for this protocol. Optional.

## How It Works

A TCP connection only carries data after the handshake. calibox therefore accepts the connection of the app itself, reads the first data, and only then connects to the server. These are two separate TCP connections.

![How a TCP connection is sniffed](/diagrams/en/sniffer-tcp.svg)

The diagram shows `enable-override-destination: true`. With `false`, `route` starts first, and the domain is read when a rule needs it.

| Protocol | The domain is read from | Why it is readable |
| --- | --- | --- |
| HTTP | The `Host` header | HTTP is not encrypted |
| TLS | The SNI in the `ClientHello` | It is sent before the encryption starts |
| QUIC | The SNI in the first packets | Their key can be derived from the packet itself |

- QUIC uses UDP, so there is no handshake to accept. The first packets are held back, read and then forwarded.
- An app that uses calibox as an HTTP or SOCKS5 proxy only sends data after a success reply. For a sniffed connection, calibox sends that reply before it connects to the server.
- If the server of a sniffed connection cannot be reached, the app therefore sees a connection that opens and then closes, not an error reply.
- If no domain is found before `timeout`, the connection continues with the address the app used.
- With ECH, the real domain is encrypted. The sniffer only finds the public name in the outer `ClientHello`.

## How Protocols Are Recognized

The port does not matter. The core compares the first bytes that the client sends with a fixed pattern. Only the protocols that your rules name are checked, each on its own. These names can be used in [`PROTOCOL`](/docs/config/route/#protocol-detection) rules.

![TCP: how the protocol is recognized](/diagrams/en/sniffer-detect-tcp.svg)

![UDP: how the protocol is recognized](/diagrams/en/sniffer-detect-udp.svg)

The domain of `tls`, `http` and `quic` is only read on the ports in [`sniffer.sniff`](#sniffer-sniff).

| Protocol | Over | The first data must be | First bytes |
| --- | --- | --- | --- |
| `tls` | TCP | A handshake record with a `ClientHello` | `16 03 ?? ?? ?? 01` |
| `ssh` | TCP | The version line of the client | `SSH-` |
| `http` | TCP | A method and a space, or the HTTP/2 preface | `GET `, `POST `, `PRI * HTTP/2.0` |
| `bittorrent` | TCP, UDP | The handshake of a peer. Over UDP, a DHT query, a request to a tracker, or the start of a uTP connection | `13 BitTorrent protocol`, `d1:ad`, `00 00 04 17 27 10 19 80`, `41` |
| `rdp` | TCP | A connection request of Remote Desktop, with lengths that fit | `03 00 ?? ?? ?? E0 00 00` |
| `smb` | TCP | The first message, any version | `FF SMB` or `FE SMB` at byte 4 |
| `mqtt` | TCP | A `CONNECT` packet | `10`, the length, then `00 04 MQTT` or `00 06 MQIsdp` |
| `postgres` | TCP | A request for encryption, or the start of a session | `00 00 00 08 04 D2 16 2F`, or `00 03 00` at byte 4 |
| `stun` | TCP, UDP | A 20-byte header with the magic cookie at byte 4, and a length that fits | `21 12 A4 42` at byte 4 |
| `dns` | TCP, UDP | A standard query with exactly one question. Over TCP, a 2-byte length comes first | No fixed value |
| `quic` | UDP | An Initial packet of version 1 or 2, at least `1200` bytes | `00 00 00 01` or `6B 33 43 CF` at byte 1 |
| `dtls` | UDP | A handshake record with a `ClientHello` | `16 FE FD` or `16 FE FF` |
| `wireguard` | UDP | The first message of a handshake, exactly `148` bytes | `01 00 00 00` |
| `ntp` | UDP | A request of a client, version 3 or 4, of `48`, `68` or `72` bytes | `1B` or `23`; the 2 highest bits can differ |

`??` can be any value. Bytes are counted from 0. For UDP, only the first packet counts.

- If the bytes received so far fit the pattern of a checked protocol but are too short, the core waits for more, up to `timeout`. If nothing fits, it stops at once.
- Only the outermost protocol is seen. HTTPS, WSS, DNS over TLS and SSH inside TLS are all `tls`. HTTP/3 is `quic`.
- A proxy protocol that imitates TLS, such as REALITY, is also `tls`.
- `bittorrent` only finds connections without encryption. Most clients can encrypt TCP connections between peers, and trackers are often reached over HTTPS, so do not rely on it to stop all of this traffic.
- `ntp` has almost no fixed bytes. Other packets of the same size can match it, so combine it with the port: `AND,((PROTOCOL,ntp),(DST-PORT,123))`.
- `wireguard` does not match variants that change the first 4 bytes, such as Cloudflare WARP or AmneziaWG.

FTP, SMTP, POP3, IMAP, Telnet, MySQL and VNC are not recognized. In these protocols, the server sends first, but the core has to choose the outbound before it connects to the server. Use the port instead, such as `DST-PORT,21,DIRECT`. Their variants that start with TLS, such as FTPS on port `990`, are recognized as `tls`.

## Defaults & Order

| Protocol | Default Ports | Buffer Limit | Notes |
| --- | --- | --- | --- |
| `http` | `[80, '8080-8880']` | 8 KiB (16 KiB total) | HTTP/1.x `Host`; IP literals are ignored |
| `tls` | `[443, 8443]` | 16 KiB | SNI of a `ClientHello` in one or more records |
| `quic` | `[443, 8443]` | 4 datagrams | SNI from the decrypted `CRYPTO` frames of a QUIC v1/v2 Initial |

- [`PROTOCOL`](/docs/config/route/#protocol-detection) rules in `route` check every port, not only the ports above. Only `http`, `tls` and `quic` carry a domain.
- If the server speaks first, the connection waits for `timeout` when its first data is read, but only once. On ports where this is usual, it waits only about `10` ms for the first data: `21`, `23`, `25`, `110`, `119`, `143`, `587`, `2525`, `3306` and `5900–5909`. [`perf.route`](/docs/config/perf/#perf-route) controls when the data is read.

Each connection goes through DNS hijack, Fake-IP restore, the `skip-*` filters, sniffing and `route`, in this order. With `enable-override-destination: false`, sniffing happens inside `route`, when a rule needs the domain.
