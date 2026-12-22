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

全局用户列表．入站认证和出站凭据都可以引用其中的用户，同一用户在多个入站间共享流量配额．

## UserObject

**`name`**: `string`

用户名．必填，不能重复．供 `IN-USER` 规则、`/users` 接口和 `user: <name>` 引用．

**`id`**: `string` | `u64`

用户 ID．可选，不能重复．供 `IN-USER-ID` 规则和 `user: { id: ... }` 引用．

**`traffic-limit`**: `u64` | `string`

流量配额．可选，省略时不限额．可以填写正整数字节，也可以使用 SI 或 IEC 单位（`B..PB`、`KiB..PiB`）．

**`username`**: `string`

HTTP(S)、SOCKS5 和 Mixed 的登录用户名．可选，省略时使用 `name`．

**`short-password`**: `string`

HTTP(S)、SOCKS5 和 Mixed 优先使用的短口令．可选，省略时使用 `password`．

**`password`**: `string`

HY2、SS 和 SS2022 使用的口令，其中 SS2022 须填写 Base64 密钥．可选．未设置 `short-password` 时，也用于 Basic 和 SOCKS5 认证．

**`uuid`**: `string`

VLESS 用户的 UUID．可选．

**`short-id`**: `string`

VLESS 用户的短标识．可选，必须与 `uuid` 同时使用．由偶数位十六进制字符组成，长度为 `0..=16` 字符．

每个用户至少需要设置 `password`、`short-password` 和 `uuid` 中的一项．

## 引用与共享配额

- 多用户入站（`http`、`https`、`socks5`、`mixed`、`hy2` 和 `vless`）使用 `users: [{ user: alice }]`．
- 出站和单账号入站（`ss` 和 `ss2022`）使用 `user: alice`，不能与内联凭据同时使用．
- 多个入站引用同一用户时，共享同一份 `traffic-limit`．TCP 和 UDP 的上下行流量合并计算．
- 出站引用只用于认证，不扣减配额．
- 重载时，如果 `name`、`id` 和 `traffic-limit` 都没有变化，累计流量会保留．进程退出后归零．
