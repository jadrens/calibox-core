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

These fields work with every `adtp-*` type. See [ADTP](/docs/protocols/adtp/) for protocol details. ADTP supports neither `dialer-proxy` nor `allowed-dialer-group`.

<!-- quote: adtp/fields-common -->

<!-- quote: adtp/fields-client -->

### `type: adtp-udp-obfs`

Scrambles every UDP datagram with a password, so that it looks like random data. See [ADTP](/docs/protocols/adtp/) for the format and its limits.

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-obfs-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-obfs-client -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp) and those below.

<!-- quote: adtp/fields-obfs -->

### `type: adtp-udp-quic`

Looks like a browser visiting an HTTP/3 site. See [The disguise of `adtp-udp-quic`](/docs/protocols/adtp/#the-disguise-of-adtp-udp-quic) for how it works and its limits.

```yaml typical
transport:
  <!-- quote: adtp/yaml-udp-quic-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-udp-quic-client -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp) and those below. `psk` is required, `cipher` must not be `none`, and `enable-zero-rtt` is `false` by default. The clocks of this device and the server may differ by at most 5 minutes.

<!-- quote: adtp/fields-sni -->

### `type: adtp-ftcp-raw`

`adtp-ftcp-*` puts a TCP header on each packet, so the network takes it for a TCP connection. This is called Fake-TCP. The packets do not go through the system's TCP, so one lost packet does not hold up the data behind it. It only works on Linux and needs root or the capabilities listed. A firewall outside the server, such as a cloud security group, must allow TCP on the port, not UDP.

With `adtp-ftcp-raw`, calibox handles the TCP packets itself. It loads no kernel program and creates no network interface. Requires Linux 5.12+, `CAP_NET_RAW` and `CAP_NET_ADMIN`.

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-raw-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-raw-client -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp) and those below.

<!-- quote: adtp/fields-ftcp -->

<!-- quote: adtp/unprivileged -->

### `type: adtp-ftcp-driver`

calibox uses UDP, and an eBPF program in the kernel turns it into TCP packets. Requires Linux 5.10+, `CAP_BPF` and `CAP_NET_ADMIN`. It does not work on interfaces without an Ethernet header, such as WireGuard and PPP.

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-driver-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-driver-client -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp), `enable-tfo` of [`adtp-ftcp-raw`](#type-adtp-ftcp-raw) and those below.

<!-- quote: adtp/fields-driver -->

### `type: adtp-ftcp-tun`

Sends and receives TCP packets through a dedicated virtual interface and NAT. Requires `/dev/net/tun` and `CAP_NET_ADMIN`. IPv4 only.

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-tun-client-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-tun-client -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp), `enable-tfo` of [`adtp-ftcp-raw`](#type-adtp-ftcp-raw) and those below.

<!-- quote: adtp/fields-tun -->
