### `type: obfs`

```yaml
security:
  type: obfs
  config:
    type: salamander
    password: '<混淆口令>'
```

**`type`**: `string`

必填，填写 `salamander`．

**`password`**: `string`

混淆口令，长度为 `4–4096` 字节．必填．两端必须一致．

**`max-packet-size`**: `integer`

发送的最大包长，单位为字节．可选．取值范围为 `1208–65507`．
