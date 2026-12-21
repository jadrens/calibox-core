---
title: mitm
sidebar_position: 12
---

# mitm

```yaml
mitm:
  enable: false
  ca-cert: ./mitm-ca.crt
  ca-key: ./mitm-ca.key
  cert-db: ./mitm-certs.db
  hosts: ['api.example.com', '*.debug.example.org']
  excluded-hosts: ['pin.debug.example.org']
  skip-cert-verify: false
  max-body-size: 4194304
  rewrites:
    - name: inject-debug-header
      kind: request-header
      pattern: '^https?://api\.example\.com/'
      action: add
      target: X-Debug
      value: Calibox
  rewrite-rules:
    - '^https?://ads\.example\.com/.* - reject-dict'
    - 'http-response ^https?://api\.example\.com/ "flag":false "flag":true'
  module-files: []
```

Local HTTPS interception and HTTP(S) rewrite engine. Zero overhead when both `mitm` and [capture](/docs/config/capture/) are disabled.

**`enable`**: `bool`

Default `false`. Toggleable at runtime via `PATCH /capture/status`.

**`ca-cert` / `ca-key`**: `string`

Optional pair. When omitted, auto-generates a 10-year ECDSA P-256 CA under `data-dir` (mode `0600`).

**`cert-db`**: `string`

Optional SQLite cache path for CA and issued leaf certs (365-day validity, LRU `512`).

**`hosts`**: `[string]`

Default `[]`. Exact, `*.`, `*suffix`, `*`, or IP (mid-label wildcards rejected).

**`excluded-hosts`**: `[string]`

Default `[]`. Exclusion list; always takes precedence over `hosts`.

**`skip-cert-verify`**: `bool`

Default `false`. Skip upstream origin TLS verification.

**`max-body-size`**: `usize`

Default `4194304` (4 MiB, range `1..=64 MiB`). Larger bodies stream through unmodified.

**`rewrites`**: \[[RewriteObject](#rewriteobject)\]

Default `[]`. Structured rewrite rules.

**`rewrite-rules`**: `[string]`

Default `[]`. Surge / Loon / QX single-line rewrite rules.

**`module-files`**: `[string]`

Default `[]`. External `.sgmodule` / `.conf` files.

## RewriteObject

```yaml
mitm:
  rewrites:
    - name: inject-debug-header
      kind: request-header
      pattern: '^https?://api\.example\.com/'
      action: add
      target: X-Debug
      value: Calibox
```

**`name`**: `string`

Optional rule name.

**`kind`**: `string`

Required: `url` | `request-header` | `response-header` | `request-body` | `response-body`.

**`pattern`**: `string`

Required URL regex.

**`action`**: `string`

Required: `url` (`302`/`307`/`reject`/`reject-200`/`reject-img`/`reject-dict`/`reject-array`), `*-header` (`add`/`replace`/`del`), `*-body` (`replace`).

**`target`**: `string`

Optional header name, redirect URL, or body regex.

**`value`**: `string`

Optional replacement value.

## Encoding & Timeouts

- Matching `response-body` rules narrow `Accept-Encoding` to `gzip, x-gzip, deflate, identity`. Unsupported encodings pass through with a 30s rate-limited warning.
- Built-in timeouts: TLS handshake `10s`, request idle `60s`, response header wait `300s`, response body idle `600s`, upgrade half-close `30s`, max header `64 KiB`.
