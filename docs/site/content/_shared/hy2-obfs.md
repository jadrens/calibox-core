### `type: obfs`

```yaml
security:
  type: obfs
  config:
    type: salamander                      # 唯一可用的值．必填
    password: '<obfs password>'           # 4-4096 字节，两端相同．必填
    # max-packet-size: 1400               # 1208-65507．默认：不限制
```

**`type`**: `string`

必填，填写 `salamander`．

**`password`**: `string`

混淆口令，长度为 `4–4096` 字节．必填．两端必须一致．

**`max-packet-size`**: `integer`

发送的最大包长，单位为字节．可选．取值范围为 `1208–65507`．
