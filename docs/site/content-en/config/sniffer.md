---
title: sniffer
sidebar_position: 11
---

# sniffer

```yaml
sniffer:
  enable: true
  enable-parse-pure-ip: true
  enable-force-dns-mapping: true
  enable-override-destination: true
  timeout: 100
  sniff:
    http:
      ports: [80, '8080-8880']
      enable-override-destination: false
    tls:
      ports: [443, 8443]
      enable-override-destination: true
    quic:
      ports: [443, 8443]
      enable-override-destination: true
  force-domain: ['+.example.org']
  skip-domain: ['*.push.example.com']
  skip-src-address: ['192.168.0.3/32']
  skip-dst-address: ['192.168.0.4/32']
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

**`timeout`**: `integer`

The total time allowed for sniffing the initial packets, in milliseconds. Default value is `100`. The valid range is `1–10000`.

**`sniff`**: `{ http?, tls?, quic? }`

The protocols to sniff. Optional. If not specified, the defaults below are used. If specified, only the listed protocols with non-empty `ports` are sniffed.

**`force-domain`**: `list of strings`

Domains that are always sniffed. Default value is `[]`. Supports exact names, `*.` and `+.` patterns.

**`skip-domain`**: `list of strings`

Domains excluded from sniffing and destination override. Default value is `[]`.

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

## Defaults & Order

| Protocol | Default Ports | Buffer Limit | Notes |
| --- | --- | --- | --- |
| `http` | `[80, '8080-8880']` | 8 KiB (16 KiB total) | HTTP/1.x `Host`; IP literals are ignored |
| `tls` | `[443, 8443]` | 16 KiB | SNI of a `ClientHello` in one or more records |
| `quic` | `[443, 8443]` | 4 datagrams | SNI from the decrypted `CRYPTO` frames of a QUIC v1/v2 Initial |

- [`PROTOCOL`](/docs/config/route/#protocol-detection) rules in `route` check every port, not only the ports above. They also recognize `dtls`, `ssh`, `dns` and `stun`, which carry no domain.
- If the server speaks first and the port is sniffed, or the connection reaches a `PROTOCOL` or `LUA` rule, it waits for `timeout`, but only once. On ports where this is usual, it waits only about `10` ms for the first data: `21`, `23`, `25`, `110`, `119`, `143`, `587`, `2525`, `3306` and `5900–5909`. [`perf.sniff`](/docs/config/perf/#perf-sniff) controls when the protocol is detected.

Each connection goes through DNS hijack, Fake-IP restore, the `skip-*` filters, sniffing and `route`, in this order.
