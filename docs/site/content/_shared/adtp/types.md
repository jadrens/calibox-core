ADTP 是 calibox 自带的传输协议，适合丢包多、延迟高的线路．它有五种 `type`，传输的内容相同，区别是报文在线路上看起来像什么．不确定时用 `adtp-udp`．

| `type` | 看起来像 | 什么时候用 | 特权 |
| --- | --- | --- | --- |
| `adtp-udp` | 普通 UDP | 默认选择，额外开销最小 | 不需要 |
| `adtp-udp-obfs` | 内容随机的 UDP | `adtp-udp` 被识别并拦截 | 不需要 |
| `adtp-udp-quic` | 浏览器访问 HTTP/3 网站 | 网络会拦截认不出的 UDP，或担心有人主动探测服务器 | 不需要 |
| `adtp-ftcp` | TCP 连接 | UDP 被限速或封锁 | 需要，仅支持 Linux 和 Windows |
| `adtp-ftcp-tls` | 浏览器访问 TLS 1.3 网站（Fake-TCP） | UDP 被限速或封锁，且首包审查或主动探测要求外层像正常 TLS 1.3 | 需要，服务端仅支持 Linux，客户端支持 Linux 和 Windows |

两端必须使用同一种 `type`．
