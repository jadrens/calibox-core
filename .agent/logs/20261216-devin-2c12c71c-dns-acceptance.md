# Devin / 2c12c71c / DNS 上游验收
状态：已完成（7846659 初验未通过，[修复后复验通过](20261216-devin-2c12c71c-dns-fixes.md)）
分支：feat/dns-transports
基线：main db35933，验收提交 7846659
依赖：无
范围：只读核对 crates/dns、crates/config、src/engine.rs、文档和实际入口，仅更新本验收记录。

## 2026-12-16T12:08+08:00

- 依据 [DNS 交付记录](20261216-gemini-f9589150-dns-transports.md) 验证传输协议、工作区契约、Fake-IP、缓存、面板与 DIRECT。并行 sniffer 工作树有配置及引擎改动，验收限定在 DNS 分支。

## 2026-12-16T12:13+08:00

### 验收结论与开发记录

- `7846659` 的父提交为 `db35933`。建议暂缓合入。此次只验收原交付，仓库内仅新增本记录，未改实现、未合并。真实进程验证使用本机回环上游，测试进程随每轮退出。
- `git diff --check db35933..7846659`、`cargo fmt --all -- --check` 通过。下列编译与测试均加 `--locked --offline -j 8`，Clippy 额外加 `-- -D warnings`。
- `cargo test -p calibox-dns` 30 单测和 7 项传输集成通过，覆盖 UDP、TCP、DoT、DoH（HTTP/1.1）、DoQ、引导和故障转移。`cargo test -p calibox --test contract` 3 项通过。`cargo build --bin calibox` 和 `cargo clippy --workspace --all-targets` 通过。`cargo test --workspace` 326 通过、0 失败、2 忽略（隔离网络 TPROXY 与 TUN 特权用例，本次未单跑）。以上计数有重叠。
- CLI `--check` 验证两组上游字段各用 tls、quic、https，相对 CA 路径含空格时加载成功，文件缺失时拒绝，共 12 个正反例。DoH HTTP/2、外部 DNS 服务和跨平台运行未覆盖。
- 从 DNS 工作树运行 `PYTHONPATH=tests/interop python3 ../.ai-data/calibox_dns_accept_2c12c71c.py`，依赖本机 dnspython、仓库联调脚本及 debug 二进制。脚本在仓库外，仅供本机复验。修正测试脚本的 bytearray 解码和字段缺失处理，加入 UDP 53 与原始报文长度检查后，连续 3 轮均为 16/22 通过，摘要一致（`target/dns-acceptance/process-{1,2,3}.log`）。通过项包括 hosts 优先、Fake-IP 租约、过滤域名 TCP/UDP 解析、面板 TXT、禁用 IPv6 的 AAAA 查询、启停 DNS 时的 TCP/UDP 53 接管、DIRECT 正缓存、常规清缓存保留租约、上游 TC 回退 TCP 及 EDNS 1232。

### 调试记录与复验条件

1. **混合上游丢 TXT**。单独 UDP 上游在 45 ms 后返回 TXT。加入 `system` 后，同名查询变成 NOERROR、0 条记录。`crates/dns/src/upstream.rs:801-820` 对系统不支持的类型构造空成功，`352-363` 取消其余任务。混合模式应让有能力处理 TXT 的上游完成响应，同时保留真实上游的 NODATA 语义。
2. **下游 UDP 未按容量截断**。上游先回 TC，TCP 重试获 4 条 TXT。无 EDNS 的 UDP 客户端实收 875 字节、TC=0。`crates/dns/src/server.rs:381-393` 直接发回完整响应。复验要求无 EDNS 按 512 字节限制并设 TC，带 EDNS 遵循协商容量，TCP 仍能拿到完整记录。
3. **Additional 地址未过滤**。启用 Fake-IP 并设置 `ipv6: false`，MX 的附加区仍收到 `198.18.0.10` 和 `2001:db8::2`。`crates/dns/src/server.rs:260-267` 仅检查 Answer。复验应保留 MX，过滤附加区不允许的 A/AAAA。
4. **DIRECT 复用 TTL=0**。对同一测试域名连续建立两条独立 SOCKS5 DIRECT 连接，A 查询只到上游一次。`crates/dns/src/upstream.rs:142-184` 只返回 IP，`crates/dns/src/server.rs:103` 使用 `crates/dns/src/debug.rs:359` 的固定缓存期。TTL=0 应两次查上游，正缓存不超过记录有效期。
5. **引导缓存在清理后被旧请求回填**。挂起首次 bootstrap A 查询，等 `POST /cache/dns/flush` 成功再放行，随后查询另一个域名，引导上游总计仅收到 1 次请求，预期 2 次。`crates/dns/src/upstream.rs:122,236,289-291` 只有清表与无条件写回。复验要覆盖在途请求，参考普通答案缓存的 generation 机制。
6. **配置快照缺字段**。`src/engine.rs:129-130` 提供两组上游，`crates/webapi/src/snapshot.rs:34-79` 的公开字段列表丢弃它们。实测 `GET /configs` 的 dns 对象只有 8 个旧字段。需在实际 HTTP 层验证两组字段可见及敏感 URL 参数、CA 本机路径脱敏。

### 交接

- 文档 `crates/dns/README.md` 查询入口段落和 `docs/configuration.md:153-158` 的关闭监听并接管 53 场景仍只描述系统解析。实测配置上游后可由上游回答。补齐未配与已配两种语义。
- 请 DNS 分支负责人补对应回归和开发、调试日志，修复后在新提交复验上述 6 项及工作区回归。
