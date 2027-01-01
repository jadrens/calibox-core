**`ftcp-mode`**: `string` | `string[]`

用哪种方式收发 Fake-TCP 报文．默认为 `auto`．`adtp-ftcp-tls` 的服务端仅支持 Linux 的 `raw`（`auto` 会自动选 `raw`，其他模式报错），客户端与 `adtp-ftcp` 相同．

- `auto`：依次尝试 `raw`、`driver`、`tun`，使用第一种可用的．
- `raw`、`driver` 或 `tun`：只用这一种，不可用时报错．
- 数组，如 `[driver, raw]`：从前到后尝试．不能为空、重复或包含 `auto`．

某种方式因系统、内核版本、权限或网卡而不可用时才会尝试下一种．端口被占用等配置错误会直接报错．所有方式都失败时，错误信息列出每种方式的原因．选中的方式写入 `info` 日志．

Windows 目前只支持 `driver`，`auto` 也会选择它．

只写 `driver` 或数组中包含 `driver` 时，入站还会占用同号的 UDP 端口．使用 `auto` 时，如果该 UDP 端口已分配给其他入站（例如 `hy2`），则不使用 `driver`．设置了 `interface-name` 时在 Linux 上只能使用 `raw`．

**`tfo`**: `boolean | 'auto'`

是否把握手和首包数据放进 `SYN`，使新连接少用一个 RTT．用于 `adtp-ftcp` 和 `adtp-ftcp-tls`，两端都要开启．使用 `adtp-ftcp-tls` 时，服务端还需要 `sysctl net.ipv4.tcp_fastopen=3`，且 `SYN` 中的握手没有后量子密钥交换．原理与限制见 [TCP Fast Open](/docs/protocols/adtp/#tcp-fast-open)．默认为 `false`．`auto` 与 `true` 相同：丢失后总会自动暂停使用．
