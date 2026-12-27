ADTP is calibox's own transport protocol, made for links with heavy loss or high latency. It has four types. They carry the same content and differ in what the packets look like on the network. If unsure, use `adtp-udp`.

| `type` | Looks like | When to use it | Privileges |
| --- | --- | --- | --- |
| `adtp-udp` | Plain UDP | The default choice, with the least overhead | No |
| `adtp-udp-obfs` | UDP with random content | `adtp-udp` is recognized and blocked | No |
| `adtp-udp-quic` | A browser visiting an HTTP/3 site | The network blocks UDP it does not recognize, or you expect someone to probe the server | No |
| `adtp-ftcp` | A TCP connection | UDP is throttled or blocked | Yes, Linux and Windows |

Both ends must use the same `type`.
