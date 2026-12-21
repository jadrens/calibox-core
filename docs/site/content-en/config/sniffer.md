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

Extracts domain names from the first packet of TCP/UDP flows (HTTP `Host`, TLS SNI, QUIC Initial SNI) for routing and optional destination override.

**`enable`**: `bool`

Default `false`. Hot-updatable via `PATCH /configs` (`sniffing`).

**`enable-parse-pure-ip`**: `bool`

Default `true`. Sniff raw IP destinations.

**`enable-force-dns-mapping`**: `bool`

Default `true`. Continue sniffing connections restored from Fake-IP.

**`enable-override-destination`**: `bool`

Default `true`. Override outbound destination with the sniffed domain.

**`timeout`**: `u64`

Default `100` ms (range `1..=10000`). Total deadline for initial packet sniffing.

**`sniff`**: `{ http?, tls?, quic? }`

Optional. Uses defaults below when omitted; when set, **only declared protocols with non-empty `ports` run**.

**`force-domain`**: `[string]`

Default `[]`. Exact, `*.`, or `+.` patterns forced through sniffing.

**`skip-domain`**: `[string]`

Default `[]`. Patterns excluded from sniffing and override.

**`skip-src-address` / `skip-dst-address`**: `[string]`

Default `[]`. Source or destination IP/CIDR exclusions.

### SniffProtocolObject

```yaml
sniffer:
  sniff:
    tls:
      ports: [443, 8443]
      enable-override-destination: true
```

**`ports`**: `[u16 | string]`

Single port integers or `'start-end'` ranges (`1..=65535`).

**`enable-override-destination`**: `bool`

Optional per-protocol override of the top-level setting.

## Defaults & Order

| Protocol | Default Ports | Buffer Limit | Notes |
| --- | --- | --- | --- |
| `http` | `[80, '8080-8880']` | 8 KiB (16 KiB total) | HTTP/1.x `Host`, ignores IP literals |
| `tls` | `[443, 8443]` | 16 KiB | Single/multi-record `ClientHello` SNI |
| `quic` | `[443, 8443]` | 4 datagrams | QUIC v1/v2 Initial decrypted `CRYPTO` SNI |

Order: DNS hijack → Fake-IP restore → `skip-*` filters → sniff → `route`.
