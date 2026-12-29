### `type: adtp-udp`

<!-- quote: adtp/types -->

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-client -->
```

以下字段适用于所有 `adtp-*`．协议细节见 [ADTP](/docs/protocols/adtp/)．不支持 `dialer-proxy` 和 `allowed-dialer-group`．

<!-- quote: adtp/fields-common -->

<!-- quote: adtp/fields-client -->

### `type: adtp-udp-obfs`

用口令加扰整个 UDP 报文，使其看起来像随机数据．格式与限制见 [`adtp-udp-obfs` 报文加扰](/docs/protocols/adtp/#adtp-udp-obfs-bao-wen-jia-rao)．

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-obfs-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-obfs-client -->
```

除以下字段外，与 [`adtp-udp`](#type-adtp-udp) 相同．

<!-- quote: adtp/fields-obfs -->

### `type: adtp-udp-quic`

外形是浏览器访问 HTTP/3 网站．原理与限制见 [`adtp-udp-quic` 的伪装](/docs/protocols/adtp/#adtp-udp-quic-de-wei-zhuang)．

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-quic-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-quic-client -->
```

除以下字段外，与 [`adtp-udp`](#type-adtp-udp) 相同．`psk` 必填，`cipher` 不能为 `none`，`send-earlydata` 默认为 `false`．本机与服务端的时钟相差不能超过 5 分钟．

<!-- quote: adtp/fields-sni -->

<!-- quote: adtp/fields-fingerprint -->

### `type: adtp-ftcp`

给报文加上 TCP 头，让网络以为这是 TCP 连接，这种做法称为 Fake-TCP．报文不经过系统的 TCP，因此丢一个包不会卡住后面的数据．它只支持 Linux，需要 root 或下表中的权限．服务器外部的防火墙（例如云服务商的安全组）要放行该端口的 TCP，而不是 UDP．使用 `raw` 时，服务器自身的防火墙也要放行．

收发这种报文有三种方式，用 `ftcp-mode` 选择．它们在线路上的格式相同，两端不必一致．

<!-- quote: adtp/ftcp-modes -->

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-client -->
```

除以下字段外，与 [`adtp-udp`](#type-adtp-udp) 相同．只属于某种方式的字段，仅在 `ftcp-mode` 可能选中该方式时才能设置，`auto` 可能选中任何一种．

<!-- quote: adtp/fields-ftcp -->

<!-- quote: adtp/fields-driver -->

<!-- quote: adtp/fields-tun -->

### `type: adtp-ftcp-tls`

外形是浏览器访问 TLS 1.3 网站的 Fake-TCP 连接．原理与限制见 [`adtp-ftcp-tls` 的伪装](/docs/protocols/adtp/#adtp-ftcp-tls-de-wei-zhuang)．

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-tls-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-tls-client -->
```

使用 [`adtp-udp`](#type-adtp-udp) 的通用字段、[`sni`](#sni) 以及 [`adtp-ftcp`](#type-adtp-ftcp) 的 `ftcp-mode` / `driver-*` / `tun-*` 字段（不支持 `tfo`）．`sni` 和 `psk` 必填，`cipher` 不能为 `none`，`send-earlydata` 默认为 `false`．客户端支持 Linux 的 `raw`、`driver`、`tun` 和 Windows 的 `driver`．

<!-- quote: adtp/fields-fill-holes -->

<!-- quote: adtp/unprivileged -->
