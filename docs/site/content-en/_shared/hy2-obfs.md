### `type: obfs`

```yaml
security:
  type: obfs
  config:
    type: salamander
    password: '<obfs password>'
```

**`type`**: `string`

Required. Must be `salamander`.

**`password`**: `string`

The obfuscation password, `4–4096` bytes long. Required. It must match on both ends.

**`max-packet-size`**: `integer`

The largest packet to send, in bytes. Optional. The valid range is `1208–65507`.
