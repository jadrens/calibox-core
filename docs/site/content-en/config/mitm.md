---
title: mitm
sidebar_position: 12
---

# mitm

```yaml
mitm:
  enable: false
  persist: true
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

Decrypts HTTPS locally and rewrites HTTP and HTTPS requests and responses. It adds no overhead when both `mitm` and [capture](/docs/config/capture/) are disabled.

**`enable`**: `boolean`

Whether to enable MITM. Default value is `false`. It can be changed at runtime with `PATCH /capture/status`.

**`persist`**: `boolean`

Whether to save hosts and rules added through the [API](/docs/other/webapi/mitm/) to `<data-dir>/mitm.db`. Default value is `true`. When set to `false`, an existing file is not used, and new hosts and rules are kept until calibox exits. The generated CA is always saved to `cert-db`.

**`ca-cert` / `ca-key`**: `string`

The paths of the CA certificate and private key. They must be set together. If not specified, a 10-year ECDSA P-256 CA is generated under `data-dir` with file mode `0600`.

**`cert-db`**: `string`

The path of the SQLite file with the generated CA and its private key. Default value is `<data-dir>/cert.db`. Not used if `ca-cert` and `ca-key` are set.

Leaf certificates are valid for 365 days. Up to `512` are kept in memory.

**`hosts`**: `list of strings`

The hosts to decrypt. Default value is `[]`. Supports exact names, `*.`, `*suffix`, `*` and IP addresses. Wildcards in the middle of a label are rejected.

**`excluded-hosts`**: `list of strings`

The hosts that are never decrypted. Default value is `[]`. This list takes precedence over `hosts`.

**`skip-cert-verify`**: `boolean`

Whether to skip TLS certificate verification of the origin server. Default value is `false`.

**`max-body-size`**: `integer`

The maximum body size that can be rewritten, in bytes. Default value is `4194304` (4 MiB). The valid range is `1 to 64 MiB`. Larger bodies are streamed through unmodified.

**`rewrites`**: [`list of objects`](#mitm-rewrites)

Rewrite rules in structured form. Default value is `[]`.

**`rewrite-rules`**: `list of strings`

Single-line rewrite rules in Surge, Loon or QX syntax. Default value is `[]`.

**`module-files`**: `list of strings`

External `.sgmodule` or `.conf` files to load. Default value is `[]`.

## `mitm.rewrites`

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

The name of the rule. Optional.

**`kind`**: `string`

What the rule rewrites. Required. Available values: `url`, `request-header`, `response-header`, `request-body`, `response-body`.

**`pattern`**: `string`

The regular expression matched against the URL. Required.

**`action`**: `string`

The action to perform. Required. The available values depend on `kind`:

- `url`: `302`, `307`, `reject`, `reject-200`, `reject-img`, `reject-dict`, `reject-array`.
- `*-header`: `add`, `replace`, `del`.
- `*-body`: `replace`.

**`target`**: `string`

The header name, redirect URL or body regular expression, depending on the rule. Optional.

**`value`**: `string`

The replacement value. Optional.

## Encoding & Timeouts

- When a `response-body` rule matches, `Accept-Encoding` is narrowed to `gzip, x-gzip, deflate, identity`. Bodies in other encodings pass through unmodified. The warning for this is limited to one every 30s.
- The timeouts are fixed: `10s` for the TLS handshake, `60s` for an idle request, `300s` for the response headers, `600s` for an idle response body, and `30s` for a half-closed upgraded connection.
- Headers are limited to `64 KiB`.
