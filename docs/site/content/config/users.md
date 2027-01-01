---
title: users / 用户
sidebar_position: 5
---

# users / 用户

```yaml
users:
  - name: alice                           # 必填，不能重复
    # id: 7                               # 供 IN-USER-ID 使用的文本或数字，不能重复．默认：无
    # traffic-limit: 10GiB                # 配额，字节数或带单位：B-PB、KiB-PiB．默认：不限
    # username: alice-basic               # 用于 HTTP(S)、SOCKS5、Mixed 和 NaiveProxy．默认：同 name
    # short-password: '<short-password>'  # 用于 HTTP(S)、SOCKS5、Mixed 和 NaiveProxy．默认：同 password
    password: '<password>'                # 用于 HY2、TUIC、AnyTLS、Tsubasa、SS 和 SS2022．默认：无
    # uuid: '<vless-uuid>'                # 用于 VLESS、LFP 和 TUIC．默认：无
    # short-id: 'a1b2'                    # 用于 VLESS，0-16 位十六进制，位数为偶数．需要 uuid．默认：无
    # sudoku-key: '<private-key>'         # 用于 Sudoku 出站和入站（可自动导出凭据）．默认：无
    # sudoku-credential: '<credential>'   # 用于 Sudoku 入站（不含用户私钥）．默认：无
```

全局用户列表．入站认证和出站凭据都可以引用其中的用户，同一用户在多个入站和出站间共享流量配额．

**`name`**: `string`

用户名．必填，不能重复．供 `IN-USER` 规则、`/users` 接口和 `user: <name>` 引用．

**`id`**: `string` | `integer`

用户 ID．可选，不能重复．使用数字时不能为负数．供 `IN-USER-ID` 规则和 `user: { id: ... }` 引用．

**`traffic-limit`**: `integer` | `string`

流量配额，可以填写字节数，也可以填写带单位的字符串，如 `10GiB` 或 `1.5TB`．必须大于 `0`．`KB` 到 `PB` 按 1000 换算，`KiB` 到 `PiB` 以及 `K` 到 `P` 按 1024 换算．可选，省略时不限额．除非 [`stats.persist`](/docs/config/stats/) 为 `true`，否则 calibox 启动时从 `0` 开始累计．

**`username`**: `string`

HTTP(S)、SOCKS5、Mixed 和 NaiveProxy 的登录用户名．可选，省略时使用 `name`．

**`short-password`**: `string`

HTTP(S)、SOCKS5、Mixed 和 NaiveProxy 的密码．可选，省略时使用 `password`．

**`password`**: `string`

HY2、TUIC、AnyTLS、Tsubasa、SS 和 SS2022 使用的密码，其中 SS2022 须填写 Base64 密钥．可选．未设置 `short-password` 时，也用于 Basic 和 SOCKS5 认证．

**`uuid`**: `string`

VLESS、LFP 和 TUIC 用户的 UUID．可选．

**`short-id`**: `string`

VLESS 用户的短标识．可选，必须与 `uuid` 同时使用．由偶数位十六进制字符组成，长度为 `0–16` 字符．

**`sudoku-key`**: `string`

Sudoku 用户的 43 字符私钥．可选，可用于 Sudoku 出站，也可在 Sudoku 入站引用该用户时自动导出 `credential`．

**`sudoku-credential`**: `string`

Sudoku 用户的 54 字符凭据（由 `calibox-core keygen sudoku` 生成，不含私钥）．可选，用于 Sudoku 入站；若与 `sudoku-key` 同时填写则两者必须匹配．

每个用户至少需要设置 `password`、`short-password`、`uuid`、`sudoku-key` 和 `sudoku-credential` 中的一项．

## 引用与共享配额

- 多用户入站（`http`、`https`、`socks5`、`mixed`、`naive`、`hy2`、`tuic`、`vless`、`lfp`、`anytls`、`tsubasa` 和 `sudoku`）使用 `users: [{ user: alice }]`．
- 出站和单账号入站（`ss` 和 `ss2022`）使用 `user: alice`，不能与内联凭据同时使用．
- 引用同一用户的所有入站和出站共享同一份流量统计和 `traffic-limit`．TCP 和 UDP 的上下行流量合并计算．
- 每条连接只计一次：入站认证出用户时计入该用户；入站没有用户时，计入所选出站引用的用户．
- 重载时，如果 `name`、`id` 和 `traffic-limit` 都没有变化，累计流量会保留．
