---
title: users
sidebar_position: 5
---

# users

```yaml
users:
  - name: alice                           # Required, unique
    # id: 7                               # Text or number for IN-USER-ID, unique. Default: none
    # traffic-limit: 10GiB                # Quota in bytes or with a unit, B-PB or KiB-PiB. Default: unlimited
    # username: alice-basic               # For HTTP(S), SOCKS5, Mixed and NaiveProxy. Default: same as name
    # short-password: '<short-password>'  # For HTTP(S), SOCKS5, Mixed and NaiveProxy. Default: same as password
    password: '<password>'                # For HY2, TUIC, AnyTLS, Tsubasa, SS and SS2022. Default: none
    # uuid: '<vless-uuid>'                # For VLESS, LFP and TUIC. Default: none
    # short-id: 'a1b2'                    # For VLESS, 0-16 hex digits, even length. Needs uuid. Default: none
    # sudoku-key: '<private-key>'         # For Sudoku outbounds and inbounds. Default: none
    # sudoku-credential: '<credential>'   # For Sudoku inbounds (without private key). Default: none
```

Global users. They can be referenced by inbounds for authentication and by outbounds for credentials, and they carry a shared traffic quota.

**`name`**: `string`

The name of the user. Required. It must be unique. It is referenced by `IN-USER`, `/users` and `user: <name>`.

**`id`**: `string` | `integer`

The ID of the user. Optional. It must be unique. A number must not be negative. It is referenced by `IN-USER-ID` and `user: { id: ... }`.

**`traffic-limit`**: `integer` | `string`

The traffic quota, as a number of bytes or a string with a unit, for example `10GiB` or `1.5TB`. It must be above `0`. `KB` to `PB` are powers of 1000; `KiB` to `PiB`, or `K` to `P`, are powers of 1024. If not specified, traffic is unlimited. Totals start at `0` when calibox starts, unless [`stats.persist`](/docs/config/stats/) is `true`.

**`username`**: `string`

The username for HTTP(S), SOCKS5, Mixed and NaiveProxy. If not specified, the default is `name`.

**`short-password`**: `string`

The password for HTTP(S), SOCKS5, Mixed and NaiveProxy. If not specified, `password` is used.

**`password`**: `string`

The password for HY2, TUIC, AnyTLS, Tsubasa, SS and SS2022. For SS2022 it must be a Base64 key. It is also used for Basic and SOCKS5 authentication when `short-password` is not set. Optional.

**`uuid`**: `string`

The UUID for VLESS, LFP and TUIC. Optional.

**`short-id`**: `string`

A hex string of even length with `0–16` characters. Optional. Requires `uuid`.

**`sudoku-key`**: `string`

The 43-character Sudoku user private key. Optional. Used by Sudoku outbounds, and can also derive the user credential automatically for Sudoku inbounds.

**`sudoku-credential`**: `string`

The 54-character Sudoku user credential from `calibox-core keygen sudoku` (without the private key). Optional. Used by Sudoku inbounds; when set alongside `sudoku-key`, both must match.

Each user must set at least one of `password`, `short-password`, `uuid`, `sudoku-key`, and `sudoku-credential`.

## Reuse & Quotas

- Inbounds with multiple users (`http`, `https`, `socks5`, `mixed`, `naive`, `hy2`, `tuic`, `vless`, `lfp`, `anytls`, `tsubasa`, `sudoku`) use `users: [{ user: alice }]`.
- Outbounds and inbounds with a single key (`ss`, `ss2022`) use `user: alice`. It cannot be combined with inline credentials.
- All inbounds and outbounds that reference the same user share its statistics and its `traffic-limit`. TCP and UDP traffic counts together, in both directions.
- Each connection counts once: for the user that the inbound authenticated, or if there is none, for the user that the chosen outbound references.
- An in-process reload keeps the counters if `name`, `id` and `traffic-limit` have not changed.
