# calibox-proxy

为 calibox-core 提供 HTTP/1、HTTPS、SOCKS5 和单端口 `mixed`（HTTP + SOCKS5）入站及出站。库只处理协议，根程序持有监听地址、路由表和 Fake-IP 映射。

## 接入

根程序先提取 `name` 和 `listen`，绑定 Tokio TCP 监听器，再把剩余配置作为 `serde_json::Value` 传入。以下两个函数展示入站启动和出站注册。

```rust
use std::sync::Arc;
use anyhow::Result;
use calibox_transport::Handler;
use calibox_proxy::{Inbound, Outbound, Proxy, serve};
use serde_json::{Value, from_value};
use tokio::net::TcpListener;

async fn start(listener: TcpListener, name: String, value: Value,
               router: Arc<dyn Handler>) -> Result<()> {
    let config: Inbound = from_value(value)?;
    serve(listener, name, config, router).await
}

fn build(value: Value) -> Result<Arc<dyn Handler>> {
    let config: Proxy = from_value(value)?;
    Ok(Arc::new(Outbound::new(config)?))
}
```

`serve` 持续接收连接，每个连接独立运行。配置或监听器出错时返回错误。每次入站调用提交 `Flow`，其中 `inbound` 是监听器名称，`source` 是 TCP 对端或 UDP 数据报的实际来源，`host` 是域名或不带方括号的 IP，`port` 是目标端口。根程序负责还原 Fake-IP、选择路由及调用出站。适配器透传目标域名，仅代理服务器和 SOCKS5 中继地址可能需要本地解析。

## 配置

入站示例

```json
{"type":"https","tls":{"certs":[{"cert-file":"certs/proxy.pem","key-file":"certs/proxy.key"}]}}
```

出站示例

```json
{"type":"https","server":"127.0.0.1","port":8443,"tls":{"server-name":"proxy.example","ca-file":"certs/ca.pem"}}
```

SOCKS5 入站和出站分别可用 `{"type":"socks5"}` 和 `{"type":"socks5","server":"127.0.0.1","port":1080}`。明文 HTTP 使用 `"type":"http"`。单端口混合入站使用 `"type":"mixed"`（按首字节 `0x05` 识别 SOCKS5，其余按明文 HTTP 处理，仅支持通过 `users` 配置认证，省略 `users` 表示免认证）。

| 字段 | 适用范围 | 规则 |
| --- | --- | --- |
| `type` | 两端必填 | `http`、`https`、`socks5`、`mixed`（仅入站） |
| 入站 `users` | 入站可选 | 含非空 `username`、`password` 的对象数组（不可为空数组，用户名不得重复）；省略表示免认证 |
| 入站 `fullcone` | `socks5`/`mixed` 入站可选 | 布尔值，默认省略（`false`）；供根程序为直连 UDP 启用 Fullcone NAT，`http`/`https` 入站拒绝该字段 |
| 出站 `auth` | 出站可选 | 含非空字符串 `username`、`password` 的对象。省略表示免认证。HTTP Basic 用户名不能含冒号，SOCKS5 按 RFC 1929 限制每项为 1–255 字节；`mixed` 同时满足两项约束 |
| `server`、`port` | 出站必填 | 代理主机名或无方括号 IP，端口为 1–65535 的整数 |
| `tls.certs` | HTTPS 入站必填 | 证书列表，字段与 VLESS 入站的 `tls` 相同：`cert-file`/`cert`、`key-file`/`key`、`server-names`。同级的 `client-ca-file`/`client-ca` 启用 mTLS，`alpn` 只能为 `[http/1.1]` |
| `tls.server-name` | HTTPS 出站可选 | 证书校验名称，域名用于 SNI，默认取 `server`。 |
| `tls.ca-file` | HTTPS 出站可选 | 在 WebPKI 根证书基础上追加的 PEM CA 文件 |

配置键采用 kebab-case。从 YAML 启动时，根程序相对配置文件目录解析证书路径。直接调用 crate 时，相对路径以进程工作目录为准。仅 `https` 接受 `tls`。HTTPS 为客户端到代理的 HTTP/1 over TLS，CONNECT 建立后原样双向传输。

## 协议与排查

- HTTP 入站支持 CONNECT 和普通请求。普通请求按每次请求的绝对 URI 或 Host 选择目标，转为源站路径，移除代理认证和逐跳头，流式转发请求体和响应体。HTTP/HTTPS 出站的 `connect` 通过 CONNECT 返回字节流，上游须允许对应端口。
- SOCKS5 支持 CONNECT 和 UDP ASSOCIATE。TCP 控制连接决定 UDP 关联的生命周期。客户端端口为 0 时，首个合法数据报确定来源端口。分片和不匹配的来源会被丢弃。每个控制连接最多 64 个目标会话。
- SOCKS5 出站的 `associate` 为同一流复用 TCP 控制连接和 UDP 套接字，支持连续发包与多回包。控制连接关闭会结束关联。HTTP/HTTPS 出站拒绝 UDP。核心会话空闲 60 秒释放。
- 出站直接向调用者返回错误。入站 HTTP 认证失败返回 407，连接目标失败返回 502，SOCKS5 通过状态码报告失败。失败时不回退到直连。
- 根程序启用支持环境过滤的 tracing 订阅器后，可用 `RUST_LOG=calibox_proxy=debug` 查看连接错误。HTTPS 校验失败时核对证书 SAN、`server-name` 和 CA 文件。UDP 无应答时核对控制连接、客户端源端口及中继端口可达性。

## 本地验证

在工作区根目录执行。测试使用回环监听器、运行时生成的临时证书及 `.invalid` 域名，覆盖公开接口、认证、TLS 校验、HTTP 多目标复用、早到隧道数据和 UDP 转发。

```sh
cargo fmt -p calibox-proxy --check
cargo clippy -p calibox-proxy --all-targets -- -D warnings
cargo test -p calibox-proxy
```
