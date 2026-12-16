# Devin / 2c12c71c / calibox 主工作区集成
状态：已完成（集成与建库，ARM64 HTTP/3 偶发超时待定位）
分支：main（首次建库基线）
基线：空仓库
依赖：无
范围：crates/ss/tests/loopback.rs、crates/dirtls/、crates/reality/、crates/inbound/、crates/proxy/、crates/hy2/ 集成、src/、crates/core/、crates/config/、crates/linux/、crates/tun/ 的 NAT 接口、tests/interop/、examples/、docs/、.agent/、AGENTS.md、CLAUDE.md

## 2026-12-16T10:05+08:00 本会话补录

- 前期已将协议运行移入 Rust 进程，接入 LuaJIT 路由、SS/SS2022、HY2 拥塞控制、Android 宿主接口、UDP 缓冲复用及描述符耗尽恢复。早期两台 Linux 主机的临时测试已回收。详细过程见 [开发日志](../../docs/development-log.md) 和 [调试日志](../../docs/debug-log.md)。
- 已集成 DNS 过滤、全局用户与配额、面板 DNS、日志、内存、测速、重载和更新。引擎处理连接取消、模式切换、规则和进程快照，策略组选择写入数据目录。`python3 tests/interop/controller.py` 与 `python3 tests/interop/native.py` 通过，Fullcone 前工作区 249 项通过。
- `src/fullcone.rs` 和 `crates/core/src/udp.rs` 增加 TUN DIRECT 共享映射和回包地址。引擎逐目标决策。修复 TUN 配置解构漏字段，接入回包来源回写。单独映射测试、`cargo clippy --workspace --all-targets --locked -- -D warnings` 和 Linux 构建通过。Windows GNU CLI 交叉检查通过，有未使用函数警告，驱动运行待测。
- 本地独立 fork 回环基线中，calibox 客户端 TLS 1.3 通过，明文 TCP、UDP 超时，HTTP/3 失败。反向 TCP 通过，其他反向项目待复测。对端仅用于测试。
- 新增本目录、入口指引和按会话分开的日志。三名子任务在独立副本工作，已要求交付时同步日志。下列状态为分工登记，待各自交付后复核。

| 会话 | 负责范围 | 交接边界 |
| --- | --- | --- |
| Devin a4572732 | crates/dirtls/、crates/reality/ | Vision、REALITY、dirtls、XUDP，主工作区复测互通 |
| Devin 3c7525ae | crates/hy2/ | 早期数据、传输参数和反代，主工作区核对配置 |
| Devin 51a6284a | crates/tun/、crates/inbound/、crates/proxy/ | TUN 栈、系统接管、mixed，集成时保留 NAT 配置、来源回写及 API 测试 |

下一步核对交付差异，复测 Linux 隔离网络、Android、协议互通和工作区，更新文档及日志。

## 2026-12-16T10:07+08:00 主工作区复测

- Linux 两份示例通过配置检查。`tests/interop/` 下 controller、tls_echo、native、fd_pressure 和 linux_netns 均退出 0。Android ARM64 严格 Clippy、CLI 和共享库构建通过，真机 android-smoke 通过并清理。
- 接续范围为 `crates/tun/src/stack/system.rs` 和 `tests/interop/linux_netns.py`，核对三种栈回包来源。

## 2026-12-16T10:08+08:00 Fullcone 验证

- 三栈 `python3 tests/interop/linux_netns.py` 均通过。同一客户端发往多个目的地址的报文在模拟上行复用源端口，第三方 UDP 回包保留地址。Android 真机默认 MTU 通过三轮 C 宿主检查，设备临时文件已移除。1420 尚待集成。
- 同步 `src/engine.rs` 配置快照、示例和文档。`crates/webapi/src/monitor.rs` 中 procfs 解析器仅在使用它的平台及测试编译。

## 2026-12-16T10:09+08:00 快照校验

- `cargo test --workspace --locked` 通过。隔离网络前置检查缺少 endpoint-independent-nat，原因是 `crates/webapi/src/snapshot.rs` 过滤新字段。将该布尔开关加入允许列表并重测。
- 独立 fork 回环补测，反向 TCP、UDP、HTTP/3 通过，反向 TLS 1.3 失败。对端库要求混合密钥组，已同步给协议负责人。

## 2026-12-16T10:11+08:00 合并 [TUN 子任务](20261216-devin-51a6284a-tun.md)

- 快照修复后 netns 和严格 Clippy 通过。将 `crates/tun`、`crates/inbound`、`crates/proxy` 的独立交付与原输入比较，主工作区保留三栈 NAT 支持，接入 `src/lib.rs`、`Cargo.lock` 和配置快照。

## 2026-12-16T10:15+08:00 交叉检查和 IPv6 分片

- 主工作区 TUN、mixed、入站测试通过，Windows GNU CLI 与 macOS ARM64 TUN 交叉检查通过。Android 严格检查发现 TPROXY 导入未限定 Linux，已修复。
- 隔离 netns 在 MTU 1420 下，IPv4 长包与 IPv6 短包成功，IPv6 长包失败。确认旧 etherparse 对 IPv6 M 位使用错误掩码，内部对称测试无法发现，升级 TUN 依赖并增加 RFC 8200 字节断言。接下来检查 TCP 超限反馈及重测。

## 2026-12-16T10:21+08:00 协议交付与映射分工

- 主工作区 TCP 会话上限跨 TUN 和 auto-redirect 共享，TCP/UDP 均有节流告警。三栈 1420 分片 ping、Android 真机 C 宿主三轮和 CLI 通过，直连 TPROXY 容器回环通过。本机内核缺 nft fib 和 tproxy，改用支持模块的隔离环境。
- 已对照初始包，合入 [DirTLS 第一阶段](20261216-devin-a4572732-dirtls.md) 和 [HY2](20261216-devin-3c7525ae-hy2.md)。前者双向 fork TCP、TLS 1.3、UDP、HTTP/3 通过。协议三包 cargo test 通过。第二阶段由 a4572732 负责升级、指纹和发送路径。主会话独占 XUDP，多目标保持 Handler 逐目标分派，以鉴权后的入站、账号和 GlobalID 限定共享范围。

## 2026-12-16T10:25+08:00 XUDP 与隔离网络

- XUDP 对数字目标复用同一出站、入站、用户和源地址的隧道，GlobalID 在同一账号内复用 DIRECT 映射。回包来源经统计包装和 SOCKS5 透传。native.py 多目标端口、第三方回复和 fork 双向八项通过。旧单测调用签名已同步，补入跨账号和重连测试。
- musl 控制头长度类型和对齐已修正。静态 ns-inbound 与 ns-netns 在 VM 独立 unshare -Urn 内通过真实 nft TPROXY、MTU 1420、strict-route、排除与 auto-redirect。TCP 改为原子申领失败时记录节流告警。
- Gemini 正改 crates/ss，严格检查曾在该模块报未使用赋值等错误，留给对应会话处理，主工作区将复查。

## 2026-12-16T10:34+08:00 第二阶段合入

- 基于第一版三方合并第二版，保留 XUDP，新增 UpgradeTag 和指纹。初版扩展 fork 测试双向 10 项通过，含多目标共享与第三方回包。新增 SS 插件回环三项失败，尚在并行开发。
- 主会话接手 Linux TFO 与 splice。仅裸 TCP 与可明确计量的路径可以切换到内核复制，有账号包装、协议转换与验证的路径继续经过原读写操作。

## 2026-12-16T10:46+08:00 主工作区验证

- 合入 a4572732、3c7525ae、51a6284a 三份交付。补入 core TFO、裸 DIRECT 计量借用、Linux 双向 splice 和 Vision 直通下行 splice。普通账号包装仍走异步读写。首次构建缺少 Server::bind，补齐监听接口后主程序通过。Gemini f9589150 已完成 SS 目录工作，复查全工作区 315 通过、2 个特权测试另跑，严格 Clippy 通过。
- native、controller、tls_echo、fd_pressure、linux_netns 通过，展开 mixed、TPROXY、TUN 配置并通过 --check。strace 确认 TCP_FASTOPEN、TCP_FASTOPEN_CONNECT 与有数据的 splice。主机 tcp_fastopen=1。两种客户端指纹均收到升级成功事件，反向 Xray 需显式启用 FakeDNS 再验。
- Android Clippy 对已带 const 块的 thread_local 展开误报，接手 crates/hy2/src/obfs.rs。twpq1 原生回环通过，独立 Xray 只放行回环 IP，首次使用域名失败已回收，改为 IP 复试。两台临时目录仍在验证。

## 2026-12-16T10:58+08:00 回包归属和并发回归

- `crates/dirtls/src/xudp.rs`、`src/fullcone.rs` 统一按同族活动目标的最小地址和端口归属第三方回包，精确匹配优先。加入身份隔离、同族选择和移除后重选断言。`tests/interop/native.py` 新增延迟首包 48 轮 TLS 回显。两条 splice 路径均在本机触发。
- `cargo test --workspace --locked` 首轮 317 通过、2 忽略。新增回包用例后的复跑中，SS 空闲回收测试遇到端口占用，Gemini 已结束，主会话接手该测试的虚拟时间同步。

## 2026-12-16T11:07+08:00 端口争用复查

- `crates/ss/tests/loopback.rs` 首次 30 轮全并发 4 轮端口冲突，去掉外部插件用例后 30 轮通过。协调探测与子进程创建仍有冲突，已撤回互斥和固定端口方案。改用服务端 `prepare` 先绑定，遇到 AddrInUse 最多尝试 8 个端口。50 轮中仅剩 TCP-only 用例出现一次冲突，已让该用例持有 UDP 直到 TCP 绑定完成，重新跑 100 轮。
- `tests/interop/native.py` 确认延迟首包为独立用例，普通 TLS 1.3、TLS 1.2 和两项升级断言仍在。`src/fullcone.rs` 按来源和地址族建表，继续核对双栈回包隔离。同步 `README.md`、`crates/dirtls/README.md`、`docs/configuration.md`、`docs/contracts.md` 及两份开发调试记录。

## 2026-12-16T11:19+08:00 集成回归和远端复测

- SS 11 项并发 100 轮，空闲回收单测 100 轮，全通过。`crates/core/src/udp.rs` 增加 `same_reply_family`，`src/fullcone.rs`、`crates/dirtls/src/xudp.rs` 在回包回退时区分 IPv4 映射和原生 IPv6。实测 Linux 双栈监听可收到映射地址，新增双栈回归通过。已同步 `docs/contracts.md`、`docs/development-log.md` 和 `docs/debug-log.md`。
- `cargo fmt --all -- --check`、`cargo check --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`（319 通过，0 失败，2 项特权测试另验）、`cargo build --locked --bin calibox`、两个示例 `--check` 均通过。控制器、TLS、原生协议、FD 压力、27 组 Linux netns 通过。Chrome 双向 16 项及 Firefox 客户端 8 项通过，Vision 延迟首包和计量、半关闭、取消均通过。
- Android ARM64 CLI、共享库、严格 Clippy 通过。真机 C 宿主 MTU 1420 连续三轮、UID 0、LuaJIT、进程及正则 TCP/UDP 与两个负例通过，已回收。Windows GNU CLI 与 macOS ARM64 TUN `cargo check` 通过。
- 两台静态版测试已完成基准、FD 压力和清理。`target/vpn-relay-twpq1-static.json` 双跳首轮 32 个包超时，另记 31 个迟到或重复。`target/vpn-relay-twpq1-static-recheck.json`、`target/vpn-relay-client-arm64-static.json` 零丢包。x86-64 上 SS、SS2022、HY2 双向 12 项通过。ARM64 完整回环两轮通过，额外复跑一次 HY2 Brutal 的 curl HTTP/3 超时，另行检查。

## 2026-12-16T11:29+08:00 ARM64 HTTP/3 诊断

- 原脚本第三轮再次复现 Brutal 超时。带源站侧计数的四档 64 次通过，另一次完整套件连续 9 轮通过。两档 Brutal 共 94 次 HTTP/3 请求通过，其中一次前置配置校验失败，另有早期诊断在启动、SOCKS5 请求阶段中断。未在超时现场取得源站侧计数。
- 主会话负责 `tests/interop/tls_echo.py` 和 `tests/interop/native.py` 的临时端口选择和失败诊断。测试配置在真正启动前可能重复取到同一端口，现有选择也未检查 UDP。保持原测试标准和 3 秒 HTTP/3 限时，产品接口不变。

## 2026-12-16T11:33+08:00 交接

- 已同步三名子任务的日志和交付。`tests/interop/tls_echo.py` 为测试进程去重端口并检查 UDP 可用性。`tests/interop/native.py` 增加档位、配置校验退出码和 HTTP/3 收发数，转发线程异常传回主线程。已同步 `docs/debug-log.md`、`docs/development-log.md`。
- 本机 `python3 tests/interop/tls_echo.py`、`controller.py`、`native.py`、`fd_pressure.py` 均通过。模拟 curl 28 和异常回包均触发预期失败，连续选择 256 个不同端口通过。ARM64 静态版完整套件五轮通过，各档 HY2 和 VLESS 分别 5 次 HTTP/3，全程保留 3 秒限时。远端临时部署均已清理。
- 后续待复现 ARM64 偶发超时，同一次失败需对照入口、出口与源站计数。尚待 Windows/macOS 实机、普通 Android APK 授权与跨 UID、服务端 SYN 数据、指纹及 UpgradeTag 逐字段对照。HY2 其余边界见 `crates/hy2/README.md`。

## 2026-12-16T11:34+08:00 首个 Git 基线

- `main` 原为空分支，仓库独立且无远端。将已有集成结果、测试、文档、许可证及 AI 协作记录纳入首次提交。
- `.agent/README.md` 和 `AGENTS.md` 规定每个独立功能单独开分支。并行 AI 通过独立工作树隔离修改，交接日志注明分支、起点和依赖。
- 核对 192 个暂存文件，`cargo metadata --locked --no-deps --format-version 1` 的 16 个包均包含清单及构建入口。`git diff --cached --check`、`git check-ref-format --branch feat/dns-cache-ttl` 和文档链接检查通过。构建目录、运行配置和本机诊断数据均已排除。
