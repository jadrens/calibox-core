---
title: mitm
sidebar_position: 12
---

# mitm

```yaml typical
mitm:
  enable: true
  hosts: ['api.example.org']                  # Hosts to decrypt
  rewrites:
    - kind: request-header                    # Add a header to requests
      pattern: '^https://api\.example\.org/'
      action: add
      target: X-Debug
      value: Calibox
```

```yaml full
mitm:
  enable: true                                  # Decrypt HTTPS and rewrite requests. Default: false
  hosts: ['api.example.org', '*.example.net']   # Hosts to decrypt. Default: []
  # excluded-hosts: ['pin.example.net']         # Never decrypted, even if in hosts. Default: []
  # persist: true                               # Save hosts and rules added through the API. Default: true
  # cert-db: ./mitm-certs.db                    # File for the generated CA. Default: <data-dir>/cert.db
  # ca-cert: ./mitm-ca.crt                      # Your own CA, instead of cert-db. Needs ca-key. Default: none
  # ca-key: ./mitm-ca.key                       # Private key of ca-cert. Default: none
  # disable-cert-verify: false                  # Do not check the certificate of the server. Default: false
  # max-body-size: 4194304                      # Largest body to rewrite in bytes, 1-67108864. Default: 4194304
  # rewrites:                                   # Rewrite rules as objects. Default: []
  #   - name: inject-debug-header               # Default: none
  #     kind: request-header                    # url | request- or response-header | request- or response-body. Required
  #     pattern: '^https://api\.example\.org/'  # Regular expression for the URL. Required
  #     action: add                             # add | replace | del for headers, others see below. Required
  #     target: X-Debug                         # Header, redirect URL or text to replace. Not for reject
  #     value: Calibox                          # New value. Default: empty
  # rewrite-rules:                              # Rules in the syntax of Surge, Loon or QX. Default: []
  #   - '^https?://ads\.example\.org/.* - reject-dict'
  #   - 'http-response ^https?://api\.example\.org/ "flag":false "flag":true'
  # module-files: ['./debug.sgmodule']          # .sgmodule or .conf files. Default: []
```

Decrypts HTTPS locally and rewrites HTTP and HTTPS requests and responses. It adds no overhead when both `mitm` and [capture](/docs/config/capture/) are disabled.

**`enable`**: `boolean`

Whether to enable MITM. Default value is `false`. It can be changed at runtime with `PATCH /capture/status`.

**`persist`**: `boolean`

Whether to save hosts and rules added through the [API](/docs/other/webapi/mitm/) to `<data-dir>/mitm.db`. Default value is `true`. When set to `false`, an existing file is not used, and new hosts and rules are kept until calibox exits. The generated CA is always saved to `cert-db`.

**`ca-cert` / `ca-key`**: `string`

The paths of the CA certificate and private key. They must be set together. If not specified, an ECDSA P-256 CA that is valid for 10 years is generated and saved to `cert-db`.

**`cert-db`**: `string`

The path of the SQLite file with the generated CA and its private key. Default value is `<data-dir>/cert.db`. Not used if `ca-cert` and `ca-key` are set.

Leaf certificates are valid for 365 days. Up to `512` are kept in memory.

**`hosts`**: `list of strings`

The hosts to decrypt. Default value is `[]`. Supports exact names, `*.`, `*suffix`, `*` and IP addresses. A `*` is only possible at the start. An entry with `-` in front, such as `-pin.example.net`, is excluded.

**`excluded-hosts`**: `list of strings`

The hosts that are never decrypted. Default value is `[]`. This list takes precedence over `hosts`.

**`disable-cert-verify`**: `boolean`

Whether to skip TLS certificate verification of the origin server. Default value is `false`.

**`max-body-size`**: `integer`

The maximum body size that can be rewritten, in bytes. Default value is `4194304` (4 MiB). The valid range is `1–67108864` (64 MiB). Larger bodies are passed on unmodified.

**`rewrites`**: [`list of objects`](#mitm-rewrites)

Rewrite rules in structured form. Default value is `[]`.

**`rewrite-rules`**: `list of strings`

Single-line rewrite rules in Surge, Loon or QX syntax. Default value is `[]`.

**`module-files`**: `list of strings`

External `.sgmodule` or `.conf` files to load, of at most 4 MiB each. Default value is `[]`. The hosts in their `[MITM]` section are added to `hosts`. Relative paths are resolved from the directory of the YAML file.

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

- `url`: `302` and `307` redirect to `target`. The others answer without asking the server: `reject` with `403`, and with `200` `reject-200` (empty), `reject-img` (a 1x1 GIF), `reject-dict` (`{}`) and `reject-array` (`[]`).
- `*-header`: `add`, `replace`, `del`.
- `*-body`: `replace`.

**`target`**: `string`

The name of the header, the redirect URL, or the regular expression for the text to replace in the body. Required, except for the `reject` actions.

**`value`**: `string`

The new value of the header, or the replacement text. Default value is empty.

## Encoding & Timeouts

- When a `response-body` rule matches, `Accept-Encoding` is narrowed to `gzip, x-gzip, deflate, identity`. Bodies in other encodings pass through unmodified. The warning for this is limited to one every 30s.
- The timeouts are fixed: `10s` for the TLS handshake, `60s` for an idle request, `300s` for the response headers, `600s` for an idle response body, and `30s` for a half-closed upgraded connection.
- Headers are limited to `64 KiB`.
