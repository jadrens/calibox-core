# Devin / 75d0f106 / 出站拨号代理
状态：待集成
分支：feat/dialer-proxy
基线：main 89c3856
依赖：无
范围：crates/{config,group,core,outbound,proxy,ss,dirtls,hy2,webapi}、src/、tests/、中文文档与日志。

## 2026-12-16T12:26+08:00

- 从 bundle 独立克隆，已核对工作树、分支和相关日志。负责拨号组、逐出站控制、链式拨号与回环验证。并行 sniffer 由集成者负责，保持 Handler 契约，尽量避免触及 engine 的流量处理。

## 2026-12-16T12:28+08:00

- cargo check --workspace --locked 基线通过。确认 sniffer 复用节点表，将切换封装在节点代理内，以不可变 Handler 链隔离多路复用会话。

## 2026-12-16T12:28+08:00

- 配置提取出站专属字段并拒绝 null，增加 dialer 分组及可见性校验。src/dialer.rs 原子替换受影响的链路，控制器沿用 REST 鉴权和重载互斥。待接协议构造器后编译。

## 2026-12-16T12:29+08:00

- 已接入 HTTP(S)、SOCKS5、SS/SS2022 和 VLESS，SOCKS5 控制和数据走同一上游，外部 SIP003 在启动前拒绝链式拨号。VLESS 重试仍用固定链。

## 2026-12-16T12:29+08:00

- 提前预编译工作区时缺少尚未添加的 Dialer 与 build_with_dialer。现已补上并实现 HY2 Quinn 抽象套接字，旧 UDP 持有 Session。链式 HY2 拒绝跳端口。

## 2026-12-16T12:32+08:00

- cargo check --workspace --locked、cargo test --locked -p calibox --test dialer 通过。真实控制器、两跳 SOCKS5 TCP/UDP、SS、UoT、HY2 跨链切换、鉴权与并发隔离已覆盖。Rust 1.100 严格 Clippy 在基线 crates/dirtls/src/hello.rs 触发 chunks_exact_to_as_chunks，仅放行该 lint 后通过。按 README 另装 Rust 1.96.0，工作区严格 Clippy 通过。

## 2026-12-16T12:32+08:00

- 补齐 GET /group、所有配置默认分支的环路校验、HY2 上游 UDP 校验。补 HTTPS、可直达地址禁止静默回退、VLESS 损坏升级后的重拨、配置与依赖路径测试。cargo test --locked -p calibox -p calibox-dirtls 通过，Rust 1.96 严格 Clippy 复验通过。

## 2026-12-16T12:34+08:00

- 简化 SOCKS5 控制通道，直拨时在装箱前读取 peer，链式控制通道沿用服务端主机名。普通组与拨号选择复用 selection_guard。Rust 1.96 首轮 cargo test --workspace --locked 331 项通过，2 项需 CAP_NET_ADMIN 的测试默认忽略，后续复验最终代码。

## 2026-12-16T12:35+08:00

- HY2 将每个候选地址与其传输绑定，控制器对无效链路或不支持的传输返回固定 400 消息。增加 SS2022 经拨号器的回环、隐藏组普通入口、旧 HY2 TCP 和 VLESS 缓冲流测试。已同步配置说明、接口契约和 Web API 中文文档。

## 2026-12-16T12:36+08:00

- 最终 cargo +1.96.0 fmt --all --check、check --workspace --locked、clippy --workspace --all-targets --locked -- -D warnings 与 test --workspace --locked 全部通过。332 项通过、0 失败，2 项隔离网络特权用例默认忽略。开发与调试日志已同步。

## 2026-12-16T12:36+08:00

- git diff --cached --stat 和 --check 已核对。交付 feat/dialer-proxy 相对 89c3856 的独立增量，由主工作区复核及集成 sniffer。逐节点覆盖只驻内存，组内仅出站和 DIRECT，最多 16 个出站。外部 SIP003、HY2 端口跳跃无法链式拨号。未验证其他平台、外部互通和特权网络用例。
