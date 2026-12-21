# ADTP 重传启动模型

训练工具只依赖 Python 和 NumPy。模型、预处理常数和阈值作为 Rust 常量随程序发布，推理不依赖 Python。启用方式见 [ADTP §8.2.1](../../docs/adtp.md)。同目录的 train_scheduler 脚本处理独立的 FEC 模型。

## 从固定样本重训

```bash
mkdir -p .ai-data
OPENBLAS_NUM_THREADS=1 python3 tools/adtp_ml/train_retx.py \
  tools/adtp_ml/retx_tun.jsonl --output .ai-data/retx_weights.rs
cmp .ai-data/retx_weights.rs crates/adtp/src/retx_weights.rs
```

本次使用 NumPy 2.5.5。运行环境或数学库不同可能有末位浮点差异。保留每组链路的三档实测汇总，包含速率、RTT、丢包概率、队列大小、传输量、种子与各档观测值。没有地址、业务内容或密钥。

每个档位使用独立进程重放相同链路参数。实际到包时间会受调度、ACK 聚合和丢包位置影响。仅三档都拿到足量特征的组进入拟合及离线评估。输入取原版首次决策时的五个特征，不提供配置带宽、配置 RTT、后续传输结果或场景编号。目标为相对原版的效用差：

```text
100 × (ln(有效吞吐 / 原版有效吞吐) − 0.35 × ln(正向 IP 字节 / 原版正向 IP 字节))
```

0.35 是这次实验选取的开销权重。指标不衡量共享瓶颈公平性或应用消息 p99。按 RTT 为 35、125 ms 或带宽为 72 Mbps 整组留出，其余训练。用训练集统计量标准化，三个固定种子各取 90% 训练样本拟合。比较三模型最低预测与 1.0 阈值属于保守选档规则，不代表经过校准的概率。离线评估根据原版特征选择对应实测档位，另做独立端到端对照。

## 重新采集

Linux 主机需 Python 3.12+、iproute2、用户和网络命名空间以及 TUN。使用隔离环境的测试程序，普通构建不读取强制档位环境变量。采集和正式测试的二进制应分开保存。

```bash
mkdir -p .ai-data
cargo build --release -p calibox-adtp --example adtp_vs_tcp_stress --features retx-ml-lab
cp "${CARGO_TARGET_DIR:-target}/release/examples/adtp_vs_tcp_stress" .ai-data/retx-lab
python3 tools/adtp_ml/collect_retx.py .ai-data/retx-lab --workers 6 > .ai-data/new.jsonl
```

采集程序控制 ADTP_LAB_PROFILE，选择 base、careful 和 fast。新采集的结果有计时噪声，不保证与固定样本相同。若训练程序报无完整样本，请确认使用了带实验特性的二进制。

## 对照

```bash
cargo build --release -p calibox-adtp --example adtp_vs_tcp_stress
BIN="${CARGO_TARGET_DIR:-target}/release/examples/adtp_vs_tcp_stress"
unshare -Urn python3 tools/adtp_retx_link.py "$BIN" --rounds 3
unshare -Urn python3 tools/adtp_retx_link.py "$BIN" --rounds 3 --ml-startup
```

使用第七列的含握手吞吐比较。profile 为选档记录，base 也涵盖不满足推理条件的连接。多二进制模式下开关作用于所有支持该参数的 ADTP 程序。已记录的旧版 e5551c7 忽略该参数。内核 TCP 使用 bbr。结果见 [调试日志](../../docs/debug-log.md)。
