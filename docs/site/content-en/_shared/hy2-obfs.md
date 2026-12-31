### `type: obfs`

```yaml
security:
  type: obfs
  config:
    type: salamander                      # salamander | header. Required
    password: '<obfs password>'           # 4-4096 bytes, the same on both ends. Required for salamander
    header: srtp                          # srtp | wechat | dtls | utp | wireguard. Default: none
    # max-packet-size: 1400               # At least 1200 plus what the obfuscation adds. Default: no limit
```

**`type`**: `string`

Required. Possible values:

- `salamander`: scrambles whole packets with the password.
- `header`: only puts the packet header set by `header` before each packet. What follows can still be recognized as QUIC. Requires `header` and does not allow `password`.

**`password`**: `string`

The obfuscation password, `4–4096` bytes long. Required for `type: salamander`. It must match on both ends.

**`header`**: `string`

A packet header that goes before each UDP packet, so that it looks like one of another protocol. Optional. It must match on both ends.

| Value | Protocol it imitates | Length |
| --- | --- | --- |
| `srtp` | Media of video calls (SRTP) | 4 bytes |
| `wechat` | WeChat video calls | 13 bytes |
| `dtls` | DTLS 1.2 | 13 bytes |
| `utp` | BitTorrent (µTP) | 4 bytes |
| `wireguard` | WireGuard | 4 bytes |

The header only changes how each packet starts, not the sizes of the packets or when they are sent. It is best used together with `salamander`.

The same in Xray is `finalmask.udp` with `salamander` first and `mkcp-legacy` second, with the same value as its `header`.

**`max-packet-size`**: `integer`

The largest packet to send, in bytes. Optional. The minimum is `1200` plus what the obfuscation adds, that is `8` bytes for `salamander` and the length of the header. The maximum is `65507`.
