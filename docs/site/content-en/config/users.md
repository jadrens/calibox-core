---
title: users
sidebar_position: 5
---

# users

```yaml
users:
  - name: alice
    id: 7
    traffic-limit: 10GiB
    username: alice-basic
    short-password: '<short-password>'
    password: '<password>'
    uuid: '<vless-uuid>'
    short-id: 'a1b2'
```

Global user directory for inbound authentication, outbound credential reuse, and shared traffic quotas.

## UserObject

**`name`**: `string`

Required. Unique identifier referenced by `IN-USER`, `/users`, and `user: <name>`.

**`id`**: `string` | `u64`

Optional. Unique ID referenced by `IN-USER-ID` and `user: { id: ... }`.

**`traffic-limit`**: `u64` | `string`

Optional (unlimited when omitted). Positive bytes or SI/IEC units (`B..PB`, `KiB..PiB`).

**`username`**: `string`

Optional. Username for HTTP(S) / SOCKS5 / Mixed; defaults to `name`.

**`short-password`**: `string`

Optional. Preferred short password for HTTP(S) / SOCKS5 / Mixed; falls back to `password`.

**`password`**: `string`

Optional. Password for HY2, SS, SS2022 (Base64 key), and Basic/SOCKS5 fallback.

**`uuid`**: `string`

Optional. VLESS UUID.

**`short-id`**: `string`

Optional. Requires `uuid`; even-length hex, `0..=16` chars.

Each entry must define at least one of `password`, `short-password`, or `uuid`.

## Reuse & Quotas

- Multi-user inbounds (`http`, `https`, `socks5`, `mixed`, `hy2`, `vless`) use `users: [{ user: alice }]`.
- Outbounds and single-key inbounds (`ss`, `ss2022`) use `user: alice` (mutually exclusive with inline credentials).
- Referencing the same user across multiple inbounds shares one combined TCP+UDP `traffic-limit`. Outbound references do not deduct quota.
- In-process reloads preserve counters when `name`, `id`, and `traffic-limit` remain unchanged.
