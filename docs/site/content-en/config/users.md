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

Global users. They can be referenced by inbounds for authentication and by outbounds for credentials, and they carry a shared traffic quota.

## UserObject

**`name`**: `string`

The name of the user. Required. It must be unique. It is referenced by `IN-USER`, `/users` and `user: <name>`.

**`id`**: `string` | `u64`

The ID of the user. Optional. It must be unique. It is referenced by `IN-USER-ID` and `user: { id: ... }`.

**`traffic-limit`**: `u64` | `string`

The traffic quota. Accepts a positive number of bytes or a string with an SI or IEC unit (`B..PB`, `KiB..PiB`). If not specified, traffic is unlimited.

**`username`**: `string`

The username for HTTP(S), SOCKS5 and Mixed. If not specified, the default is `name`.

**`short-password`**: `string`

The password for HTTP(S), SOCKS5 and Mixed. If not specified, `password` is used.

**`password`**: `string`

The password for HY2, SS and SS2022. For SS2022 it must be a Base64 key. It is also used for Basic and SOCKS5 authentication when `short-password` is not set. Optional.

**`uuid`**: `string`

The VLESS UUID. Optional.

**`short-id`**: `string`

A hex string of even length with `0..=16` characters. Optional. Requires `uuid`.

Each user must set at least one of `password`, `short-password` and `uuid`.

## Reuse & Quotas

- Inbounds with multiple users (`http`, `https`, `socks5`, `mixed`, `hy2`, `vless`) use `users: [{ user: alice }]`.
- Outbounds and inbounds with a single key (`ss`, `ss2022`) use `user: alice`. It cannot be combined with inline credentials.
- When several inbounds reference the same user, their TCP and UDP traffic counts towards one `traffic-limit`. Traffic of outbounds that reference the user is not counted.
- An in-process reload keeps the counters if `name`, `id` and `traffic-limit` have not changed.
