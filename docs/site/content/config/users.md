---
title: users / 用户
sidebar_position: 5
---

# users / 用户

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

全局用户目录，供入站认证、出站凭据复用与跨入站共享流量配额。

## UserObject

**`name`**: `string`

必填。唯一用户名标识，供 `IN-USER` 规则、`/users` 接口与 `user: <name>` 引用。

**`id`**: `string` | `u64`

可选。唯一用户 ID，供 `IN-USER-ID` 规则与 `user: { id: ... }` 引用。

**`traffic-limit`**: `u64` | `string`

可选。省略则不限额。支持正整数字节或 SI/IEC 单位（`B..PB`、`KiB..PiB`）。

**`username`**: `string`

可选。HTTP(S) / SOCKS5 / Mixed 登录用户名；省略时取 `name`。

**`short-password`**: `string`

可选。HTTP(S) / SOCKS5 / Mixed 优先使用的短口令；缺省回退 `password`。

**`password`**: `string`

可选。HY2、SS、SS2022（Base64 密钥）与 Basic/SOCKS5 回退口令。

**`uuid`**: `string`

可选。VLESS 用户 UUID。

**`short-id`**: `string`

可选。须配合 `uuid`；偶数位 Hex，`0..=16` 字符。

每个用户至少须提供 `password`、`short-password` 或 `uuid` 之一。

## 引用与共享配额

- 多用户入站（`http` / `https` / `socks5` / `mixed` / `hy2` / `vless`）使用 `users: [{ user: alice }]`。
- 出站及单账号入站（`ss` / `ss2022`）使用 `user: alice`（与内联凭据互斥）。
- 同一用户在多个入站被引用时共享同一 `traffic-limit`（TCP+UDP 上下行合计）；出站引用仅用于认证，不扣减配额。
- 进程重载时若 `name`、`id`、`traffic-limit` 未变则保留累计计量；进程退出后归零。
