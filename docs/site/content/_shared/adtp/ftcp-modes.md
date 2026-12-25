| `ftcp-mode` | 做法 | 需要 | `auto` 何时选用 |
| --- | --- | --- | --- |
| `raw` | calibox 直接收发 TCP 报文，不加载内核程序，也不新建网卡 | Linux 5.12+、`CAP_NET_RAW` 和 `CAP_NET_ADMIN` | 最先尝试 |
| `driver` | calibox 收发 UDP，由本机系统的内核驱动改写成 TCP 报文 | Linux 5.10+、`CAP_BPF` 和 `CAP_NET_ADMIN`．网卡要有以太网头，因此不能用于 WireGuard 和 PPP．Windows：管理员权限和[驱动文件](/docs/protocols/adtp/#windows-qu-dong) | `raw` 不可用，例如内核是 5.10 或 5.11．Windows 上只有这一种 |
| `tun` | 经过一块专用的虚拟网卡和 NAT 收发 TCP 报文 | `/dev/net/tun` 和 `CAP_NET_ADMIN`．仅支持 IPv4 | 前两种都不可用，例如只有 `CAP_NET_ADMIN` |
