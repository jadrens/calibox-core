ADTP 是 calibox 自带的传输协议，适合丢包多、延迟高的线路．它有六种 `type`，传输的内容相同，区别是报文在线路上看起来像什么．不确定时用 `adtp-udp`．

| `type` | 看起来像 | 什么时候用 | 特权 |
| --- | --- | --- | --- |
| `adtp-udp` | 普通 UDP | 默认选择，额外开销最小 | 不需要 |
| `adtp-udp-obfs` | 内容随机的 UDP | `adtp-udp` 被识别并拦截 | 不需要 |
| `adtp-udp-quic` | 浏览器访问 HTTP/3 网站 | 网络会拦截认不出的 UDP，或担心有人主动探测服务器 | 不需要 |
| `adtp-ftcp-raw` | TCP 连接 | UDP 被限速或封锁 | 需要 |
| `adtp-ftcp-driver` | TCP 连接 | 同上，但内核是 Linux 5.10 或 5.11 | 需要 |
| `adtp-ftcp-tun` | TCP 连接 | 同上，但只能获得 `CAP_NET_ADMIN` | 需要 |

两端必须使用同一种 `type`．三种 `adtp-ftcp-*` 发出的报文相同，因此可以混用．
