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

These fields work with every `adtp-*` type. See [ADTP](/docs/protocols/adtp/) for protocol details.

<!-- quote: adtp/fields-common -->

<!-- quote: adtp/fields-server -->

### `type: adtp-udp-obfs`

Scrambles every UDP datagram with a password, so that it looks like random data. See [ADTP](/docs/protocols/adtp/) for the format and its limits.

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-obfs-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-obfs-server -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp) and those below.

<!-- quote: adtp/fields-obfs -->

### `type: adtp-udp-quic`

Looks like a browser visiting an HTTP/3 site. See [The disguise of `adtp-udp-quic`](/docs/protocols/adtp/#the-disguise-of-adtp-udp-quic) for how it works and its limits.

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-quic-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-quic-server -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp) and those below. `psks` is required, and `cipher` must not be `none`. Use a different PSK on every server. The clocks of the clients and the server may differ by at most 5 minutes.

<!-- quote: adtp/fields-target -->

### `type: adtp-ftcp-raw`

`adtp-ftcp-*` puts a TCP header on each packet, so the network takes it for a TCP connection. This is called Fake-TCP. The packets do not go through the system's TCP, so one lost packet does not hold up the data behind it. It only works on Linux and needs root or the capabilities listed. A firewall outside the server, such as a cloud security group, must allow TCP on the port, not UDP.

With `adtp-ftcp-raw`, calibox handles the TCP packets itself. It loads no kernel program and creates no network interface. Requires Linux 5.12+, `CAP_NET_RAW` and `CAP_NET_ADMIN`.

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-raw-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-raw-server -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp) and those below.

<!-- quote: adtp/fields-ftcp -->

### `type: adtp-ftcp-driver`

calibox uses UDP, and an eBPF program in the kernel turns it into TCP packets. Requires Linux 5.10+, `CAP_BPF` and `CAP_NET_ADMIN`. It does not work on interfaces without an Ethernet header, such as WireGuard and PPP.

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-driver-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-driver-server -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp), `enable-tfo` of [`adtp-ftcp-raw`](#type-adtp-ftcp-raw) and those below.

<!-- quote: adtp/fields-driver -->

<!-- quote: adtp/fields-udp-fallback -->

### `type: adtp-ftcp-tun`

Sends and receives TCP packets through a dedicated virtual interface and NAT. Requires `/dev/net/tun` and `CAP_NET_ADMIN`. IPv4 only.

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-tun-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-tun-server -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp), `enable-tfo` of [`adtp-ftcp-raw`](#type-adtp-ftcp-raw) and those below.

<!-- quote: adtp/fields-tun -->
