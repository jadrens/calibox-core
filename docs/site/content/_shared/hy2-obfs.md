### `type: obfs`

```yaml
security:
  type: obfs
  config:
    type: salamander                      # salamander | header．必填
    password: '<obfs password>'           # 4-4096 字节，两端相同．用于 salamander，必填
    header: srtp                          # srtp | wechat | dtls | utp | wireguard．默认：无
    # max-packet-size: 1400               # 至少 1200 加上混淆增加的长度．默认：不限制
```

**`type`**: `string`

必填．可选值为：

- `salamander`：用口令打乱整个包．
- `header`：只在每个包前加上 `header` 指定的包头，后面仍是能被识别的 QUIC 包．要求填写 `header`，不能填写 `password`．

**`password`**: `string`

混淆口令，长度为 `4–4096` 字节．`type: salamander` 时必填．两端必须一致．

**`header`**: `string`

加在每个 UDP 包前面的包头，让包看起来属于另一种协议．可选．两端必须一致．

| 值 | 模仿的协议 | 长度 |
| --- | --- | --- |
| `srtp` | 视频通话的媒体流（SRTP） | 4 字节 |
| `wechat` | 微信视频通话 | 13 字节 |
| `dtls` | DTLS 1.2 | 13 字节 |
| `utp` | BitTorrent（µTP） | 4 字节 |
| `wireguard` | WireGuard | 4 字节 |

包头只改变每个包的开头，不改变包的大小和发送节奏．建议与 `salamander` 一起使用．

对应 Xray 的 `finalmask.udp`：先写 `salamander`，再写 `mkcp-legacy`，后者的 `header` 填写相同的值．

**`max-packet-size`**: `integer`

发送的最大包长，单位为字节．可选．最小值为 `1200` 加上混淆增加的长度，即 `salamander` 的 `8` 字节与包头的长度之和，最大值为 `65507`．
