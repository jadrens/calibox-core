ADTP is calibox's own transport protocol, made for links with heavy loss or high latency. It has six types. They carry the same content and differ in what the packets look like on the network. If unsure, use `adtp-udp`.

| `type` | Looks like | When to use it | Privileges |
| --- | --- | --- | --- |
| `adtp-udp` | Plain UDP | The default choice, with the least overhead | No |
| `adtp-udp-obfs` | UDP with random content | `adtp-udp` is recognized and blocked | No |
| `adtp-udp-quic` | A browser visiting an HTTP/3 site | The network blocks UDP it does not recognize, or you expect someone to probe the server | No |
| `adtp-ftcp-raw` | A TCP connection | UDP is throttled or blocked | Yes |
| `adtp-ftcp-driver` | A TCP connection | The same, but on Linux 5.10 or 5.11 | Yes |
| `adtp-ftcp-tun` | A TCP connection | The same, but only `CAP_NET_ADMIN` is available | Yes |

Both ends must use the same `type`. The three `adtp-ftcp-*` types send the same packets, so they can be mixed.
