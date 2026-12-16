# Gemini / 385aa3ae / 协议嗅探器（Sniffer）实现
状态：待集成
分支：feat/sniffer
基线：main (db35933)
依赖：无
范围：crates/sniffer/（Cargo.toml、README.md、src/）、Cargo.toml、Cargo.lock、crates/config/Cargo.toml、crates/config/src/lib.rs、src/engine.rs、src/fullcone.rs、src/lib.rs、src/sniff.rs、src/stats.rs、tests/sniffer.rs、README.md、docs/configuration.md、docs/contracts.md

## 2026-12-16T11:55+08:00

- 目标与分工：在独立工作树 `../calibox-sniffer` 的 `feat/sniffer` 分支为 calibox 实现协议嗅探（Sniffer）能力，支持 TCP（TLS ClientHello SNI、HTTP/1.x Host）与 UDP（QUIC v1/v2 Initial CRYPTO ClientHello SNI）域名嗅探，并接入 `Engine::open_tcp` 与 `Engine::associate_udp`（零侵入覆盖所有入站），支持 `override-destination`、`parse-pure-ip`、`force-dns-mapping`、`force-domain`、`skip-domain`、`skip-src-address`、`skip-dst-address`、按协议端口列表与超时配置，同时在 Web API `/configs` 暴露 `sniffing` 状态并支持运行时开关。
- 并行范围核对：已检查 `git worktree list` 与 `../calibox-dns-transports/.agent/logs/20261216-gemini-f9589150-dns-transports.md`（`feat/dns-transports` 进行中，涉及 `crates/dns/`、`src/engine.rs`、`crates/config/src/lib.rs`、`docs/configuration.md`、`Cargo.lock`）。本分支对 `src/engine.rs`、`crates/config/src/lib.rs`、`docs/configuration.md` 的改动严格限定在 `sniffer` 独立字段与独立模块（`src/sniff.rs`、`crates/sniffer/`），未修改 `dns` 相关结构与逻辑，便于集成者低冲突合并。
- 改动及原因：已从 `main`（`db35933`）创建独立工作树与分支 `feat/sniffer`，并登记本日志。

## 2026-12-16T12:19+08:00

- 目标与分工：完成 `calibox-sniffer` 核心实现、引擎集成、端到端测试、文档同步与全量验证，状态转为 `待集成`。
- 改动及原因：
  - 新增工作区 crate `crates/sniffer`（仅复用 `Cargo.lock` 既有依赖 `aes`、`aes-gcm`、`anyhow`、`hkdf`、`ipnet`、`serde`、`sha2`，零新增外部 crate）：
    - `crates/sniffer/src/config.rs`：定义顶层 `sniffer` 配置结构（`enable`、`override-destination`、`parse-pure-ip`、`force-dns-mapping`、`timeout`、`sniff.{http,tls,quic}.{ports,override-destination}`、`force-domain`、`skip-domain`、`skip-src-address`、`skip-dst-address`）与配置校验、端口范围解析、域名/CIDR 匹配。
    - `crates/sniffer/src/tls.rs`：实现 TLS ClientHello SNI 解析，支持跨多个 TLS Record 分片的 ClientHello 重组。
    - `crates/sniffer/src/http.rs`：实现 HTTP/1.x 请求 `Host` 头提取，去除端口并过滤纯 IP 字面量。
    - `crates/sniffer/src/quic.rs`：实现 QUIC v1（`0x00000001`）与 v2（`0x6b3343cf`）Initial 包解密（HKDF-Expand-Label + AES-128-ECB 包头去保护 + AES-128-GCM 解密 + CRYPTO 帧重组）并提取 TLS ClientHello SNI。
    - `crates/sniffer/src/lib.rs`：提供 `Sniffer`、`TcpPlan`、`UdpPlan`、`SniffStatus`、`SniffResult` 与 4 项单元测试；新增 `crates/sniffer/README.md`。
  - 配置与引擎集成：
    - `Cargo.toml`、`Cargo.lock`、`crates/config/Cargo.toml`、`crates/config/src/lib.rs`：引入 `calibox-sniffer`，在顶层配置接入 `sniffer` 字段并执行 `self.sniffer.validate()?`。
    - `src/sniff.rs`、`src/engine.rs`、`src/fullcone.rs`、`src/lib.rs`：抽取可克隆 `Dispatcher` 与 `PreSniff`（在嗅探资格判断前完成 Fake-IP 还原），在 `Engine::open_tcp` 与 `Engine::associate_udp` 中对需嗅探的流使用 `SniffingTcpStream`（支持缓冲、超时回退、半关闭处理，`Box` 化状态机控制内存占用）与 `SniffingUdp`（首包 QUIC 嗅探后建立会话）；无需嗅探的流保持原有直通路径与 Linux `splice` 快速路径；在 `GET/PATCH /configs` 中暴露并支持运行时切换 `sniffing` 布尔开关。
    - `src/stats.rs`：`Decision` 新增 `sniff_host` 字段，在连接快照中输出 `sniffHost`，新增 `track_with_token` / `open_with_token` 以支持延迟建连取消令牌透传。
  - 测试与文档：
    - `tests/sniffer.rs`：新增端到端回环集成测试，覆盖分片 TLS SNI + `override-destination: true`、HTTP Host + 协议级 `override-destination: false`、服务端先发超时回退、SOCKS5 UDP ASSOCIATE 下的 QUIC v1 Initial 嗅探，以及 `GET`/`PATCH /configs` `sniffing` 开关。
    - 同步更新 `README.md`、`docs/configuration.md`、`docs/contracts.md`。
- 验证命令与结果（均在 `systemd-run --user` 资源限制 `CPUQuota=800%`、`MemoryHigh=8G`、`MemoryMax=10G` 下执行）：
  - `cargo fmt --all --check`：通过（0 diff）。
  - `cargo clippy --workspace --all-targets --offline -j 6 -- -D warnings`：通过（全工作区 0 warning）。
  - `cargo test -p calibox-sniffer -p calibox-config -p calibox --offline -j 6`：全部通过——`calibox` 单元测试 38/38、`tests/aliases.rs` 1/1、`tests/contract.rs` 3/3、`tests/sniffer.rs` 1/1、`calibox-config` 单元测试 8/8、`calibox-sniffer` 单元测试 4/4。
- 待办与交接：
  - 本分支已完成开发与验证，等待集成者合入 `main`。
  - 若并行分支 `feat/dns-transports` 先合入 `main`，合并时仅需留意 `src/engine.rs`、`crates/config/src/lib.rs`、`docs/configuration.md`、`Cargo.lock` 处的相邻段合入，本分支改动均严格限定在 `sniffer` 独立字段与章节，无逻辑交叉。
