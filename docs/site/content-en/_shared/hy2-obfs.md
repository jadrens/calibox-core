### `type: obfs`

```yaml
security:
  type: obfs
  config:
    type: salamander                      # The only value. Required
    password: '<obfs password>'           # 4-4096 bytes, the same on both ends. Required
    # max-packet-size: 1400               # 1208-65507. Default: no limit
```

**`type`**: `string`

Required. Must be `salamander`.

**`password`**: `string`

The obfuscation password, `4–4096` bytes long. Required. It must match on both ends.

**`max-packet-size`**: `integer`

The largest packet to send, in bytes. Optional. The valid range is `1208–65507`.
