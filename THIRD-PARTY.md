# 第三方代码与参考

**改编**：以原代码为基础修改而来。原作者的版权声明和许可证原文保留在对应目录中。

| 来源 | 原作者 | 改编了什么 | 位置 |
| --- | --- | --- | --- |
| [shoes](https://github.com/cfal/shoes) | Alex Lau | REALITY 的握手和 TLS 1.3 记录层 | [`crates/reality/`](crates/reality/THIRD-PARTY.md) |
| [xray-rust](https://github.com/aimalygin/xray-rust) | aimalygin | Hysteria 2 的拥塞控制，QUIC 的 Chrome ClientHello | [`crates/hy2/`](crates/hy2/THIRD-PARTY.md)、[`crates/chrome-quic/`](crates/chrome-quic/THIRD-PARTY.md) |
| [Quinn](https://github.com/quinn-rs/quinn) 的分支 [xray-quinn-proto](https://crates.io/crates/xray-quinn-proto) | The quinn Developers | ClientHello 在 QUIC 首包中的排列 | [`crates/chrome-quic/`](crates/chrome-quic/THIRD-PARTY.md) |
| [h3-quinn](https://github.com/hyperium/h3) | h3 authors | HTTP/3 与 Quinn 的连接封装 | [`crates/hy2/src/dispatch.rs`](crates/hy2/THIRD-PARTY.md) |
| [Yacd](https://github.com/haishanh/yacd) | Haishan | 网页面板 | [`client-dashboard/`](client-dashboard/LICENSE) |

**移植**：原代码是 Go 或 C，对照源码改写成 Rust 或 eBPF。

| 来源 | 原作者 | 移植了什么 | 位置 |
| --- | --- | --- | --- |
| [Xray-core](https://github.com/XTLS/Xray-core) | XTLS | VLESS 加密、Vision、XUDP 和 XHTTP | [`crates/dirtls/`](crates/dirtls/THIRD-PARTY.md)、[`crates/link/`](crates/link/THIRD-PARTY.md) |
| [Xray-core 分支](https://github.com/jadrens/Xray-core) | Jadren | DirTLS | [`crates/dirtls/`](crates/dirtls/THIRD-PARTY.md) |
| [BBR v3](https://github.com/google/bbr) | Google | `cb_bbr*` 的拥塞模型，按 eBPF 的限制做了修改 | [`tools/kernel/ebpf/tcp-cc/`](tools/kernel/ebpf/tcp-cc) |
| [tsudoku](https://github.com/SUDOKU-ASCII/tsudoku) | saba | Sudoku v2（`tsudoku/1` 编解码、握手、`tsumux` 与 `httpht`） | [`crates/sudoku/`](crates/sudoku/THIRD-PARTY.md) |

**借鉴**：参考算法、数据或协议行为，代码自行编写。

| 来源 | 原作者 | 借鉴了什么 | 位置 |
| --- | --- | --- | --- |
| [tcp-brutal](https://github.com/apernet/tcp-brutal) | apernet | `cb_brutal` 按丢包补偿固定速率的算法，计算步骤与原版相近 | [`tools/kernel/ebpf/tcp-cc/`](tools/kernel/ebpf/tcp-cc) |
| [uTLS](https://github.com/refraction-networking/utls) | Refraction Networking | Chrome ClientHello 的扩展和参数 | `crates/reality/src/fingerprint.rs` |
| [Hysteria](https://github.com/apernet/hysteria) | apernet | Hysteria 2 协议，实现时对照了 Xray-core | `crates/hy2/` |
| [NaiveProxy](https://github.com/klzgrad/naiveproxy) | klzgrad | NaiveProxy 头部填充协商、前 8 帧流填充和防主动探测协议行为 | `crates/naive/` |
| [mihomo](https://github.com/MetaCubeX/mihomo)、[sing-tun](https://github.com/SagerNet/sing-tun) | MetaCubeX、nekohasekai | `auto-redirect` 的 UDP/ICMP 防火墙打标导流链与 DNS 53 端口 DNAT 规则层次 | `crates/tun/src/nft.rs` |

**直接使用**：[Patrick Hand SC](https://fonts.google.com/specimen/Patrick+Hand+SC) 字体，作者 Patrick Wagesreiter，只截取了用到的字符，仍按 [OFL](tools/code-lines/OFL.txt) 使用，位于 `tools/code-lines/`。

通过 Cargo 和 npm 引入的依赖库不在此列，见 `Cargo.lock` 以及 `client-dashboard/`、`server-dashboard/` 中的锁文件。

## 内核态代码的许可证

由内核加载的代码在 [`tools/kernel/`](tools/kernel) 中：`ebpf/tcp-cc/` 和 `ebpf/sock-owner/` 采用 GPL-2.0-or-later，`ebpf/adtp-mimic/` 和 `ebpf/syn-bait/` 采用 GPL-2.0 或 MIT，`module/` 中的内核模块采用 GPL-2.0，`windows/adtp-ftcp/` 采用 MIT 或 Apache-2.0，`windows/tcp-cc/` 采用 GPL-2.0-or-later。Windows 发布包附带未经修改的 [WinDivert](https://github.com/basil00/WinDivert)（LGPL-3.0 或 GPL-2.0）。
