# calibox-core 回环中转基准

在 Linux 上用 Python 3.9 及以上版本运行，只依赖标准库。以下命令从项目根目录执行，按实际位置替换 release 二进制路径。先快速确认链路，再在同一台空闲机器上跑完整负载。

```sh
python3 tests/interop/relay_bench.py --binary ./target/release/calibox-core --quick > quick.json
python3 tests/interop/relay_bench.py --binary ./target/release/calibox-core > relay.json
python3 tests/interop/relay_bench.py --binary ./target/release/calibox-core --lua > lua.json
```

标准输出是一份 JSON，子进程失败时日志末尾写入标准错误。退出码 0 表示三条路径均完成且通过检查，1 表示有失败，2 表示命令行参数有误。可用 `python3 -m json.tool relay.json` 查看结果。

`--lua` 在每一跳通过本地脚本按入口名称匹配同一目标，未命中时拒绝。`tcp[].latency.connect_us` 记录独立 TCP 建连至 SOCKS5 返回成功的耗时，直连只测 TCP 握手。每轮完整负载 100 次，快速模式 10 次，每次另行校验源站的 FIN 应答。`rtt_us` 测量复用已建立连接的收发。

## 判断中转路径

客户端、TCP/UDP 回显端、代理入口和控制端都使用 127.0.0.1 上的临时端口。脚本在每个实例的独立临时目录中写入 JSON 格式的 YAML，关闭 DNS，先执行 `--check -c`，再用 `-c` 启动。每组结束或发生异常时回收子进程和配置。

| JSON 键 | 数据路径 | 活跃 TCP 的预期 chains |
| --- | --- | --- |
| direct | 客户端直连回显端 | 无代理，path 为空对象 |
| single | SOCKS5 入口经 DIRECT 到回显端 | entry 为 ["DIRECT"] |
| double | SOCKS5 入口经名为 hop 的 SOCKS5 出站到第二个 SOCKS5 入口，再经 DIRECT 到回显端 | entry 为 ["hop"]，exit 为 ["DIRECT"] |

先检查顶层和各组的 `ok`、`error` 或 `errors`。首次 TCP 回显逐字节校验通过后，客户端保持该连接，依次请求各进程的 `GET /connections`，只匹配 `metadata.network == "tcp"` 的记录。各组 `path` 保存实际 `tcp_chains` 和当时的 `uploadTotal`、`downloadTotal` 快照。计数器可能延后更新。链路未确认时跳过该组性能测试。

- `tcp_half_close` 验证客户端发出尾包并关闭写侧后，仍能收到完整尾包、回显端读到 FIN 才发出的标记，最后读到 EOF。
- `udp_multi_reply` 记录每次请求的收包和丢包数。代理模式在 SOCKS5 UDP ASSOCIATE 控制连接存活期间发送一个请求，要求收到三个不同响应。最多重建两次关联重试，必须有一次收齐。UDP 验证帧头、来源地址、序号及载荷，控制端路径证据来自 TCP。

## 固定负载与指标

每条路径的 TCP、UDP 各预热一轮，预热数据丢弃。正式轮次保存在各组的 `tcp` 和 `udp` 数组。每轮先测单连接串行往返，再用新连接测并发吞吐，计时均跳过建连与 SOCKS5 协商。

| 每轮参数 | --quick | 默认 |
| --- | ---: | ---: |
| 正式轮数 | 2 | 5 |
| 串行请求数 | 100 | 500 |
| 吞吐并发流数 | 2 | 4 |
| 每流 TCP 数据量 | 4 MiB | 32 MiB |
| 每流 UDP 包数 | 512 | 4096 |

- `latency.rtt_us` 给出成功往返的 p50、p95、p99，按升序取第 ⌈样本数 × 分位比例⌉ 个值，单位微秒。TCP 每次 64 字节，UDP 每次 1200 字节。
- `throughput.mbps` 为所有流校验成功的有效载荷字节数 × 8 ÷ 总墙钟秒数 ÷ 1,000,000。回显双向经过链路，载荷只计一次。TCP 以 64 KiB 为块同时收发，UDP 每流每批发 16 包。
- UDP 串行与批量各自记录 `sent`、`received`、`lost`、`loss_pct`。每批最多等 50 ms，串行每批一包。过期未收计丢失，之后读到的过期包或重复包计入 `late_or_duplicate`。部分丢包可继续，全丢或校验失败会报错。正确性检查各限 5 秒，每轮限 30 秒。
- `latency.processes` 和 `throughput.processes` 分进程记录 Linux /proc 数据。CPU 为 utime 与 stime 的差值换算成秒，`cpu_pct` 以单核为 100%，多线程可超过 100%。短轮次可能不足一个时钟节拍，显示 0。`rss_kib` 为阶段结束时的驻留内存，`peak_rss_kib` 为进程自启动以来的峰值，含预热。直连组没有代理进程。

在路径与正确性通过后，分别比较各组各轮吞吐的中位数、尾延迟、丢包和进程开销。若双跳吞吐下降，结合两进程 CPU 与 UDP 丢包率判断是否有饱和或等待超时。三个场景共享同一 Python 事件循环驱动的客户端与回显端，直连值反映该环境下测试程序自身的处理能力。回环结果用于比较同机中转开销，公网链路还会受到实际 RTT 和带宽影响。
