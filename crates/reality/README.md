# calibox-reality

REALITY 客户端与服务端的 TLS 1.3 记录层和握手，改编自 shoes 0.3.2（见 [LICENSE](LICENSE)）。

## 密钥交换

- `RealityClientConnection::new(config)` 与 `with_hybrid(config, hybrid)` 默认使用 `Fingerprint::Chrome`（uTLS `HelloChrome_155` / `HelloChrome_Auto`），并在 `supported_groups` 和 `key_share` 中先发 X25519MLKEM768（0x11ec），再发 X25519（0x001d）。两个份额使用同一个 X25519 密钥，REALITY 认证由普通 X25519 份额派生，与 xtls/reality 的选择一致。
- 客户端第二跳（无论标准 REALITY 还是 `RealityClientConnection::in_place` 原地升级）在发送加密 `Client Finished`（`0x17`）之前均先发送 6 字节 RFC 8446 Appendix D.4 Middlebox Compatibility Mode 假 `ChangeCipherSpec`（`14 03 03 00 01 01`），与 Chrome 155及 `xtls/reality` 一致。
- `RealityClientConnection::with_hybrid(config, false)` 只发 X25519，用于旧版服务端。
- 服务端选中 0x11ec 时，握手密钥为 ML-KEM-768 共享密钥后接 X25519 共享密钥（64 字节）；选中 0x001d 时为 32 字节。服务端选中未提供的组会报错。
- `RealityServerConnection` 接受两种份额。两者都有时用普通 X25519 做认证，TLS 密钥交换优先用混合组；只有混合份额时用其中的 X25519 部分认证。
- ML-KEM 来自 `aws-lc-rs`，没有新增依赖。

## 原地升级（第二阶段）

`in_place::InPlace::new(shared, salt, masked_record)` 按 fork 的 `ech_in_place_tls13.go` 派生 UpgradeTag、认证密钥和 Vision ID；`matches(record)` 判断一条 ServerHello 记录是否带标签。

- `RealityServerConnection::in_place(masked, ephemeral_pub, keys)`：对掩码 ClientHello 直接生成 ServerHello（随机数前 16 字节为标签，回显 session ID，取客户端第一个 0x1301–0x1303 套件和第一个 0x11ec/0x001d 份额组）、ChangeCipherSpec 和一条填充到 2400–4200 字节的加密握手记录。混合组的 ML-KEM 密文是随机填充，握手密钥由 `X25519(服务端临时, 掩码临时) || 掩码共享密钥` 派生，长度等于套件哈希长度。
- `RealityClientConnection::in_place(masked, ephemeral_priv, keys)`：从等待 ServerHello 开始，要求标签匹配和 session ID 回显，其余证书 HMAC、CertificateVerify、Finished 校验与普通 REALITY 相同。

## ML-DSA-65 证书扩展签名与校验

- `RealityServerConfig.mldsa65_seed` 可配置 32 字节 FIPS 204 种子（`MLDSA65_SEED_LEN`），在普通 REALITY 握手中通过 `aws-lc-rs` 对 `HMAC-SHA512(auth_key, ed25519_public_key || ClientHello || ServerHello)` 计算 ML-DSA-65 签名（3309 字节，空上下文），并写入叶证书首个扩展 `Extensions[0]`（OID `0.0`，省略 SAN 扩展以确保位置对齐 `xtls/reality` / `Xray-core`）。
- `RealityClientConfig.mldsa65_verify` 可配置 1952 字节 ML-DSA-65 公钥（`MLDSA65_PUBLIC_KEY_LEN`），校验证书 HMAC 后进一步验签 `Extensions[0]`。省略该字段的客户端仍兼容携带 ML-DSA-65 扩展的服务端。
- `RealityServerConnection::in_place` 与 `RealityClientConnection::in_place`（ECH 拼接原地升级）不使用 ML-DSA-65 扩展，与 `Xray-core` 的 `ech_in_place_tls13.go` 一致。

## 指纹

`RealityClientConnection::new`、`with_hybrid` 与 `with_fingerprint(config, hybrid, Fingerprint::Chrome)` 默认按 uTLS `HelloChrome_155` / `HelloChrome_Auto`（`Chrome 155.0.8059.40` macOS）生成 ClientHello：包含套件表、GREASE 与首尾 GREASE 扩展、随机排列的 17 个中间扩展、ML-DSA（0x0904–0x0906）签名算法、28 个 Chrome Root Store `trust_anchors`（0xca34）、新版 ALPS（0x44cd）与 GREASE ECH（0xfe0d，含新 X25519 密钥与 144/176/208/240 字节随机负载），首条记录版本为 0x0301。`Fingerprint::parse` 只接受 `chrome`。

## 握手后 `0x16` 记录处理

- `RealityClientConnection`：握手完成后收到服务端加密的 `CONTENT_TYPE_HANDSHAKE`（`0x16`）记录时，按 TLS 1.3 握手消息头分片/粘连重组，安全消费并忽略 `NewSessionTicket`（`0x04`，兼容 Xray v26 等服务端），对未支持的 `KeyUpdate`（`0x18`）或其他握手类型以及跨不完整消息穿插的 `ApplicationData` 返回 `InvalidData` 错误（不再 `unreachable!()` panic）。
- `RealityServerConnection`：握手完成后拒绝客户端发来的任何 `0x16` 记录并返回 `InvalidData`（不再触发可被已认证客户端利用的 `unreachable!()` panic）。

## 测试

`cargo test -p calibox-reality`：76 项。`hybrid_tests` 4 项；`in_place_tests` 4 项（3 种套件 × 2 种份额组的握手与 ServerHello 字段、密钥对共享密钥/盐/ClientHello 的绑定、HRR/截断/改 session ID/改份额/改密文/错误 Finished 的拒绝、不可用的 ClientHello）；`fingerprint_tests` 4 项（Chrome 155 布局与默认构造逐字段、关闭混合组、与服务端及原地升级握手、不支持的名称）；`mldsa65_tests` 4 项（Go 1.27 `crypto/mldsa` FIPS 204 公钥向量、`Extensions[0]` OID `0.0` 编码与篡改拒绝、ML-DSA-65 握手互通与兼容性、客户端版本上下界检查）。

未与 Go 实现的 xtls/reality 在线实测互通；公钥派生已在 `mldsa65_tests` 对照 Go 1.27 实测向量。
