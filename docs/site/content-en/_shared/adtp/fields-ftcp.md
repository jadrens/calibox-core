**`ftcp-mode`**: `string` | `string[]`

How to send and receive the Fake-TCP packets. Default value is `auto`. `adtp-ftcp-tls` servers support only `raw` on Linux (`auto` selects `raw`, and any other mode is rejected); clients accept the same modes as `adtp-ftcp`.

- `auto`: tries `raw`, `driver` and `tun` in this order and uses the first that works.
- `raw`, `driver` or `tun`: uses only this mode and fails if it is not available.
- A list such as `[driver, raw]`: tried from first to last. It must not be empty, repeat a mode or contain `auto`.

The next mode is tried only if one is not available because of the system, the kernel version, the privileges or the interface. Configuration errors, such as a port in use, are reported at once. If every mode fails, the error gives the reason for each. The chosen mode is logged at `info` level.

Windows supports only `driver` for now, and `auto` selects it.

With `driver` alone or in a list, an inbound also occupies the UDP port of the same number. With `auto`, `driver` is left out if another inbound, such as `hy2`, is configured on that UDP port. With `interface-name`, only `raw` can be used on Linux.

**`tfo`**: `boolean | 'auto'`

Whether to send the handshake and the first data inside the `SYN`, which saves one round trip on a new connection. For `adtp-ftcp` and `adtp-ftcp-tls`, and needed on both ends. With `adtp-ftcp-tls`, the server also needs `sysctl net.ipv4.tcp_fastopen=3`, and a handshake inside the `SYN` has no post-quantum key exchange. See [TCP Fast Open](/docs/protocols/adtp/#tcp-fast-open) for how it works and its limits. Default value is `false`. `auto` is the same as `true`, which always pauses it after a loss.
