**`target`**: `string`

向陌生人展示的真实网站，填写 `host:port` 或本地端口（不能指向监听端口自身），与 [`http-target`](#http-target) 互斥．用于 `adtp-udp-quic`（可选，目标需支持 HTTP/3；与 `http-target` 都省略时不回应陌生人）和 `adtp-ftcp-tls`（与 `http-target` 二选一，必填其中一项，目标需支持 TLS 1.3；不能通过认证、重放、非 TLS 或迟迟收不齐握手的 TCP 连接从第 0 字节起原样转发到该地址，服务端还会探测它 `ServerHello` 之后的记录个数与长度）．它应与客户端的 `sni` 是同一个网站．见 [`adtp-udp-quic` 的伪装](/docs/protocols/adtp/#adtp-udp-quic-de-wei-zhuang) 与 [`adtp-ftcp-tls` 的伪装](/docs/protocols/adtp/#adtp-ftcp-tls-de-wei-zhuang)．

**`http-target`**: `object`

代替 [`target`](#target) 接待陌生人，只用于 `adtp-udp-quic` 和 `adtp-ftcp-tls` 服务端，与 `target` 互斥（`adtp-ftcp-tls` 必须填写两者之一）．服务端用自己的证书和私钥向陌生人回应（`adtp-udp-quic` 为 HTTP/3，`adtp-ftcp-tls` 为 TLS 下的 `h2` 或 `http/1.1`，不以 TLS 开头的连接按明文 HTTP 处理），再把请求反向代理到一个普通 HTTP 网站．合法客户端的握手形状与记录长度同样按这张证书测量．字段与 REALITY 的 `transport.config.ext.http-target` 相同：

- `dest`：HTTP 网站，填写 `host:port`、本地端口或 Unix 套接字．必填．
- `cert-file` / `cert`：证书链．`cert-file` 是 PEM 文件路径（相对配置文件目录解析），`cert` 是内联 PEM 的行列表．必填，两者只能选择一项．
- `key-file` / `key`：私钥，写法同上．必填，两者只能选择一项．
- `host`：改写每个请求的 `Host`，用于只认自己域名的网站．可选．默认保留访问者的 `Host`（HTTP/2 与 HTTP/3 的 `:authority`）．
- `alpn`：仅用于 `adtp-ftcp-tls` 的 TLS 握手 ALPN，只能是 `h2` 和 `http/1.1`．默认为 `[h2, http/1.1]`．发往 `dest` 的请求始终是 HTTP/1.1．

客户端的 `sni` 应当填证书覆盖的域名，客户端配置不需要其他改动．网站无法连接时，访问者收到 `502`．
