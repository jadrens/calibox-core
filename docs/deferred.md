# calibox-core 延后需求验收

2026-12-16 完成五项功能。使用方法见[配置说明](configuration.md)，测试范围及测量结果见[调试日志](debug-log.md#延后需求与跨实现回归)。

## 流量统计

- [x] `/connections` 列出 TCP 连接和 UDP 会话，并按入站与实际出站汇总应用负载。`/traffic` 共享约一秒的采样窗口。
- [x] 核对部分写入、失败发送、UDP 多回包、空闲回收和策略组切换。明细释放后保留累计，重启清零。内置 DNS 拦截先于计量。

## 删除别名

| 范围 | 正式字段或协议 | 拒绝的别名 |
| --- | --- | --- |
| 顶层 | `outbounds`、`groups`、`route` | `proxies`、`proxy-groups`、`rule`、`rules` |
| 入站和出站协议 | `hy2` | `hysteria2` |
| HY2 单用户入站和出站 | `password` | `auth` |
| HY2 入站 | `users`、`cert`、`key` | `clients`、`certificate`、`private-key` |
| HY2 入站用户 | `users[].auth` | `users[].password` |
| HY2 出站 | `sni` | `server-name` |
| HTTPS 出站 | `server-name` | `sni` |

- [x] 统一解析、协议注册、路径解析和 UDP 能力判断。`groups[].proxies` 是组成员列表。控制器的 `Hysteria2` 是显示名称。
- [x] CLI 和协议测试覆盖正式字段和旧名拒绝，示例与互通脚本使用正式字段。

## LuaJIT 可编程 route

- [x] 启动和 `--check` 加载本地脚本，支持根据流元数据选择固定或动态目标。[脚本接口](configuration.md#luajit-选路)
- [x] 验证静态规则顺序、Fake-IP 还原、元数据缺失、异常、非法返回、并发调用与 UDP 会话固定选路。
- [x] Linux 和 Android ARM64 实测。没有脚本规则时跳过 VM 创建。每个启用脚本的 Router 持有一个 VM，同路径闭包共享状态。

## SS 和 SS2022

- [x] 两代协议各支持三种算法，接入 Rust 入站、出站及持续 UDP。[配置和密钥要求](../crates/ss/README.md)
- [x] 验证域名及 IPv4、IPv6 目标编码、跨记录 TCP、半关闭、UDP 连发和多回包、非法配置与错误口令。另用 Xray 双向验证两种 AES-128 算法。IPv6 目标测试使用回环处理器。
- [x] 主工作区复测 TFO、内置插件与 UDP-over-TCP v1/v2 回环，配置见 [Linux 示例](../examples/linux.yaml)。

## 中转性能与路径

- [x] 保存改动前基线，运行直连、单跳 DIRECT、双跳 SOCKS5。核对两跳控制器的实际出站与 64 KiB 双向负载。
- [x] 检查 TCP 完整性、半关闭、UDP 多回包及丢包。多目标逆序回包另由 TUN 测试覆盖。
- [x] 预热后运行五轮固定负载，记录吞吐、收发包数、耗时、建连和往返分位数、CPU 与峰值 RSS。[复现命令与 JSON 字段](../tests/interop/relay_bench.md)
- [x] 对比静态和 Lua 选路，另在本机保留连接表、仅关闭字节累加做对照。各组间存在波动，现有数据不足以将开销归到单个函数。原始 JSON 见本次测试附件 `calibox-relay-complete.zip`。
