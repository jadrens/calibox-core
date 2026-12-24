# ADTP 路径基准

在同一条仿真路径上比较 ADTP、TCP 和 tsubasa。不需要 root、内核模块或 netem，只需要允许非特权用户命名空间，以及 Go 1.24、Python 3.12 和 iproute2。

每个单元运行一种传输、一条路径和一种负载，拥有独立的用户、网络和 PID 命名空间。两个 TUN 网卡由 `pathbench emu` 连接，依次经过限速、尾丢弃队列、丢包和固定时延。默认在瓶颈之后丢包，`loss-before-queue` 改为在瓶颈之前。突发丢包采用 Gilbert-Elliott 模型，坏状态下全部丢失，突发长度按包数计。

## 用法

```sh
go build -C tools/adtp_pathbench -o /tmp/pathbench .
cargo build --locked --release --bin calibox-core
cargo build --locked --release -p calibox-adtp --example adtp_path_probe

# 先校验仿真器
python3 tools/adtp_pathbench/validate.py /tmp/pathbench

# 对任意 calibox-core 二进制运行四组负载
for s in download fetch udp200 udp1000; do
  python3 tools/adtp_pathbench/run.py --suite $s --out .ai-data/adtp-pathbench/new.jsonl.gz \
    --pathbench /tmp/pathbench \
    --core target/release/calibox-core --probe target/release/examples/adtp_path_probe
done
python3 tools/adtp_pathbench/report.py .ai-data/adtp-pathbench/new.jsonl.gz

# 编解码速度，单线程
cargo run --release -p calibox-adtp --example fec_codec_bench
```

- `--core` 和 `--probe` 可重复，写成 `名称=路径` 时结果带 `@名称` 后缀，用于在同一轮里交错比较多个版本。
- `--transport` 选择 ADTP 载体，`--adtp-config '{"startup":"aggressive"}'` 把 JSON 合并到两端的 `transport.config`。
- `--tsubasa DIR` 指向自行构建的 `tsubasa-tun` 和 `yamabiko`。它们采用 PolyForm Noncommercial 许可，不随本仓库提供。
- `--stacks`、`--paths`、`--seeds`、`--secs`、`--jobs` 缩小或扩大范围。`--lock CMD` 用给定命令包裹每一批。
- `--jobs` 个单元同时起止，`--turn` 是持有一次锁时运行的组数。
- 中断后用相同的 `--out` 重新运行，已完成的单元会跳过。
- 每个单元每秒记录本机编译器占用的核数和总忙碌核数。开始前若有编译会等待；受干扰的单元标为 `disturbed`，下次运行时重测。判断只依据负载记录，不看结果。

## 负载和指标

| 负载 | 内容 | 指标 |
|---|---|---|
| `download` | 一条连接持续下载 | 后半程吞吐、全程吞吐、达到后半程吞吐 90% 的时间、每交付一字节的线上字节数、隧道进程的 CPU 时间 |
| `fetch` | 40 次 64 KiB 下载，每次新建连接，间隔随机 | 响应时间中位数、P90、最大值 |
| `trace` | 直接调用 ADTP 接口的单流下载，不经过代理 | 发送端每次采样的速率、窗口、冗余，用于分析启动阶段 |
| `udp200`、`udp1000` | 每秒 200 或 1000 个 1000 字节的数据报 | 丢失比例、迟到超过 50 ms 的比例、线上代价、增加的时延 |

`dgram-*` 直接使用 ADTP 的数据报接口。calibox 的代理协议把 UDP 放在可靠流里，因此 `adtp-fec` 等栈的数据报不会丢失，只会迟到。
