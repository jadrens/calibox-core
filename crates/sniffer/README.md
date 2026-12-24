# calibox-sniffer

协议嗅探模块，从新建 TCP 连接与 UDP 会话的首包负载中提取真实域名，用于路由匹配与可选目标覆盖。

## 支持协议

- `tls`：解析单记录及多记录分片 TLS ClientHello，提取 `server_name`（SNI）。
- `http`：解析 HTTP/1.x 请求首行与 `Host` 请求头，忽略端口与 IP 字面量。
- `quic`：解析 QUIC v1（RFC 9001）与 QUIC v2（RFC 9369）Initial 报文，按 DCID 派生 Initial 密钥、去除头部保护、解密 AEAD 负载、重组 `CRYPTO` 帧并提取 ClientHello SNI。
- 仅识别协议（供 `PROTOCOL` 规则使用，不限端口）：`tls`、`ssh`、`http`、`bittorrent`、`rdp`、`smb`、`mqtt`、`postgres`、`quic`、`stun`、`dtls`、`wireguard`、`dns`、`ntp`，见 `detect.rs`。每个协议在方法表 `METHODS` 中占一项（TCP、UDP 各一个检查函数），只检查调用方以 `ProtocolSet` 指定的协议。

## 匹配与过滤

- 默认对未显式指定协议列表的启用配置开启 `http`（`80`、`8080-8880`）、`tls`（`443`、`8443`）、`quic`（`443`、`8443`）。
- 域名模式支持精确匹配（`example.com`）、单层通配（`*.example.com`）与后缀匹配（`+.example.com`），忽略大小写和末尾根点。
- `skip-src-address`、`skip-dst-address` 支持 CIDR 或单 IP。
- 嗅探到的域名若命中 `skip-domain` 或为非法/IP 字面量，则放弃本次嗅探并回退原始目标。
