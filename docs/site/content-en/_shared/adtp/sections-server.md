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

### `type: adtp-ftcp`

Puts a TCP header on each packet, so the network takes it for a TCP connection. This is called Fake-TCP. The packets do not go through the system's TCP, so one lost packet does not hold up the data behind it. It only works on Linux and needs root or the capabilities below. A firewall outside the server, such as a cloud security group, must allow TCP on the port, not UDP. With `raw`, the server's own firewall must allow it too.

There are three ways to handle these packets, chosen with `ftcp-mode`. They look the same on the network, and the two ends need not use the same one.

<!-- quote: adtp/ftcp-modes -->

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-server -->
```

Takes the fields of [`adtp-udp`](#type-adtp-udp) and those below. A field that belongs to one mode is only allowed if `ftcp-mode` can choose that mode. `auto` can choose any of them.

<!-- quote: adtp/fields-ftcp -->

<!-- quote: adtp/fields-driver -->

<!-- quote: adtp/fields-udp-fallback -->

<!-- quote: adtp/fields-tun -->

### `type: adtp-ftcp-tls`

Fake-TCP that looks like a browser visiting a TLS 1.3 site, handing unauthenticated or non-TLS connections to [`target`](#target) or [`http-target`](#http-target). See [The disguise of `adtp-ftcp-tls`](/docs/protocols/adtp/#the-disguise-of-adtp-ftcp-tls) for how it works and its limits.

```yaml typical
transport:
  <!-- quote: adtp/yaml-ftcp-tls-server-typical -->
```

```yaml full
transport:
  <!-- quote: adtp/yaml-ftcp-tls-server -->
```

Takes the common fields of [`adtp-udp`](#type-adtp-udp), [`target`](#target) (or [`http-target`](#http-target)) and [`ftcp-mode`](#ftcp-mode). `psks` is required, either `target` or `http-target` is required, `cipher` must not be `none`, servers support only `ftcp-mode: raw` on Linux (`auto` selects `raw`, and any other mode is rejected), and neither `tfo` nor `allow-udp-fallback` is supported. Use a different PSK on every server.
