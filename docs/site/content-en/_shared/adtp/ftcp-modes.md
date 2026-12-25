| `ftcp-mode` | How it works | Requires | When `auto` uses it |
| --- | --- | --- | --- |
| `raw` | calibox handles the TCP packets itself. It loads no kernel program and creates no network interface | Linux 5.12+, `CAP_NET_RAW` and `CAP_NET_ADMIN` | Tried first |
| `driver` | calibox uses UDP, and the kernel driver of this system turns it into TCP packets | Linux 5.10+, `CAP_BPF` and `CAP_NET_ADMIN`. The interface needs Ethernet headers, so WireGuard and PPP do not work. Windows: an administrator and the [driver files](/docs/protocols/adtp/#windows-driver) | `raw` is not available, for example on Linux 5.10 or 5.11. On Windows, always |
| `tun` | TCP packets go through a dedicated virtual interface and NAT | `/dev/net/tun` and `CAP_NET_ADMIN`. IPv4 only | Neither of the others is available, for example with only `CAP_NET_ADMIN` |
