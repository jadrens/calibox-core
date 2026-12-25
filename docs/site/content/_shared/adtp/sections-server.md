### `type: adtp-udp`

<!-- quote: adtp/types -->

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-server -->
```

以下字段适用于所有 `adtp-*`．协议细节见 [ADTP](/docs/protocols/adtp/)．

<!-- quote: adtp/fields-common -->

<!-- quote: adtp/fields-server -->

### `type: adtp-udp-obfs`

用口令加扰整个 UDP 报文，使其看起来像随机数据．格式与限制见 [`adtp-udp-obfs` 报文加扰](/docs/protocols/adtp/#adtp-udp-obfs-bao-wen-jia-rao)．

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-obfs-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-obfs-server -->
```

除以下字段外，与 [`adtp-udp`](#type-adtp-udp) 相同．

<!-- quote: adtp/fields-obfs -->

### `type: adtp-udp-quic`

外形是浏览器访问 HTTP/3 网站．原理与限制见 [`adtp-udp-quic` 的伪装](/docs/protocols/adtp/#adtp-udp-quic-de-wei-zhuang)．

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-quic-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-quic-server -->
```

除以下字段外，与 [`adtp-udp`](#type-adtp-udp) 相同．`psks` 必填，`cipher` 不能为 `none`．每台服务器应使用不同的 PSK．与客户端的时钟相差不能超过 5 分钟．

<!-- quote: adtp/fields-target -->

### `type: adtp-ftcp-raw`

`adtp-ftcp-*` 给报文加上 TCP 头，让网络以为这是 TCP 连接，这种做法称为 Fake-TCP．报文不经过系统的 TCP，因此丢一个包不会卡住后面的数据．它只支持 Linux，需要 root 或列出的权限．服务器外部的防火墙（例如云服务商的安全组）要放行该端口的 TCP，而不是 UDP．

`adtp-ftcp-raw` 由 calibox 直接收发 TCP 报文，不加载内核程序，也不新建网卡．需要 Linux 5.12+、`CAP_NET_RAW` 和 `CAP_NET_ADMIN`．

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-raw-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-raw-server -->
```

除以下字段外，与 [`adtp-udp`](#type-adtp-udp) 相同．

<!-- quote: adtp/fields-ftcp -->

### `type: adtp-ftcp-driver`

calibox 收发 UDP，由内核中的 eBPF 程序改写成 TCP 报文．需要 Linux 5.10+、`CAP_BPF` 和 `CAP_NET_ADMIN`．不能用于 WireGuard、PPP 等没有以太网头的网卡．

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-driver-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-driver-server -->
```

除以下字段外，与 [`adtp-udp`](#type-adtp-udp) 相同．还可以使用 [`adtp-ftcp-raw`](#type-adtp-ftcp-raw) 的 `enable-tfo`．

<!-- quote: adtp/fields-driver -->

<!-- quote: adtp/fields-udp-fallback -->

### `type: adtp-ftcp-tun`

经过一块专用的虚拟网卡和 NAT 收发 TCP 报文．需要 `/dev/net/tun` 和 `CAP_NET_ADMIN`，仅支持 IPv4．

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-tun-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-tun-server -->
```

除以下字段外，与 [`adtp-udp`](#type-adtp-udp) 相同．还可以使用 [`adtp-ftcp-raw`](#type-adtp-ftcp-raw) 的 `enable-tfo`．

<!-- quote: adtp/fields-tun -->
