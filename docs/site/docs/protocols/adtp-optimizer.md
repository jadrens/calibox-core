---
title: "ADTP 调度优化与轻量 ML 设计"
sidebar_position: 2
---

# ADTP 数学调度优化与 Colab 轻量 ML 辅助调度技术设计

> **状态**：架构审查草案（Phase 1 落地蓝图）  
> **适用范围**：`calibox-adtp` 默认 FEC 模式（`AdtpMode::Fec`，`cid & 1 == 0`），对应模块 `crates/adtp/src/optimizer.rs`、`crates/adtp/src/wire.rs`、`crates/adtp/src/fec.rs`  
> **配套训练脚本**：`tools/adtp_ml/train_scheduler_colab.py`

---

## 1. 背景与当前纯数学优化器的能力边界

`calibox-adtp` 在默认 FEC 模式（`cid & 1 == 0`）下已采用 2D 联合效用优化器 `UtilityOptimizer` 取代传统 BBR，通过单一连续旋钮 `dial: i8 ∈ [-100, 100]` 联合决策：
- $x$：归一化在途预算（含 FEC 冗余包），即 $\text{cwnd} = x \cdot \widehat{\text{BDP}}$；
- $y$：FEC 冗余率（$\text{repair} / \text{data} \in [0, 0.60]$）。

目标效用函数定义在 `evaluate_utility`（`crates/adtp/src/optimizer.rs`）：

$$U(x, y) = a(\text{dial}) \cdot \text{clip}\!\left(\frac{G}{G_{\max}},\, 0,\, 1.25\right) + \frac{b(\text{dial})}{1 + A} + \frac{c(\text{dial})}{1 + J}$$

其中 $A = \max(0, (D_{\text{avg}} - D_0)/D_0)$、$J = \max(0, (D_{p95} - D_0)/D_0)$，权重 $(a, b, c)$ 由 `UtilityWeights::from_dial(dial)` 线性映射并满足 $a + b + c = 1$。

当前三时间尺度纯数学闭环（Fast 拥塞护栏 + Medium 解析冗余 `analytic_redundancy` + Slow 2-point SPSA）在稳态理想信道下已能达到较高收敛效率，但在**真实互联网非平稳复杂链路**下暴露出三个结构性瓶颈：

1. **纯比例拥塞阈值在低 $D_0$ 链路下易误触发**：当前快环护栏使用 `net_q_ratio = (rtt_us - d0_us) / d0_us > q_guard`（`dial = -100` 时 `q_guard = 0.10`）。在回环（$D_0 \approx 0.5\text{ ms}$）或同城专线（$D_0 \approx 2\text{ ms}$）场景下，$0.10 \cdot D_0 = 50\sim 200\ \mu\text{s}$，远低于 OS 调度抖动、GRO/LRO 聚合与 Wi-Fi 帧间隔噪声，导致无拥塞时频繁误退让。
2. **解析公式对非理想信道存在系统性偏差**：`analytic_redundancy` 基于稳态 Gilbert-Elliott 方差放大因子 $F_b = \text{clip}(2L_b - 1, 1, 9)$ 与正态上尾近似 $z(\delta) \approx \sqrt{2\ln(1/\delta)}$，无法精确刻画“Token-Bucket 限速器超额陡崖丢包”（此时加 FEC 会加剧超额掉包）、“Wi-Fi 非拥塞随机抖动”以及“重度丢包下 FEC 冗余挤占瓶颈带宽”的强耦合非线性边界。
3. **SPSA 慢环收敛滞后且自带探测扰动**：2-point SPSA 每轮需 4 RTT 采样 + 6 RTT 冷却（10–16 RTT 完成一次梯度更新），在晚高峰突发丢包或蜂窝带宽跳变时响应偏慢，且 $\pm c_x, \pm c_y$ 主动扰动会在高敏场景（`dial < 0`）引入额外微抖动。

---

## 2. 架构核心原则：三层混合调度器（绝不“裸控”拥塞窗口）

### 2.1 为什么绝不用神经网络“裸控”拥塞窗口

学术界部分端到端学习拥塞控制（如 Aurora、纯 RL 控窗）直接由神经网络输出 $\text{cwnd}$ 或 pacing rate，在生产代理隧道场景存在五类不可接受的风险：

1. **OOD（分布外）崩溃不可控**：真实网络会出现训练集未覆盖的路由切换、临时黑洞、运营商限速策略变更，纯黑盒网络一旦外推失真，可能把 $x$ 推向 $3.0\times\text{BDP}$ 引发严重 Bufferbloat 或将 $x$ 锁死在极低值导致连接饿死。
2. **硬约束无法用软损失保证**：ADTP 规定了**强制 0 丢包抑制原则**（持续 0% 丢包干净链路上，即使 `dial = -100`，冗余率也必须严格收敛至 `0%`）。神经网络输出存在浮点偏置残余，若无确定性硬门控，极易在干净链路上持续泄漏 1%–3% 无效冗余带宽。
3. **突发拥塞退让实时性不足**：端到端网络依赖特征平滑窗口，面对队列骤增的瞬态响应不如确定性物理护栏可靠。
4. **违背 RFC 9265 诚实丢包审计**：FEC 恢复的数据包绝不能对拥塞控制隐瞒物理丢包。必须在物理层明确区分 `recv_ranges`（物理到达）与 `fec_ranges`（FEC 恢复），将真实物理丢包率 `p_hat` 诚实输入物理层与 ML 层。
5. **运行时依赖与跨平台代价过高**：`calibox-adtp` 需同时运行在 Linux x86_64 服务端、低内存路由器与 Android ARM64 客户端，引入 ONNX Runtime / LibTorch 会带来数十 MB 二进制膨胀、FFI 调度开销与 GC/内存抖动。

### 2.2 三层混合架构（Hard Guardrails + Analytic Baseline + Residual ML）

ADTP 采用 **“物理硬护栏 + 解析基线 + 轻量残差 ML 调度器”** 三层解耦架构：

```mermaid
flowchart TD
    Obs["UtilityObservation (每 RTT / FecAck)<br/>rtt_us, d_avg_us, d_p95_us, goodput_bps,<br/>delivery_rate_bps, phys_lost, phys_received,<br/>burst_len, rank_deficit (RFC 9265 诚实上报)"]

    Obs --> Est["信道状态估计器<br/>D0 / MAD 抖动 / Bw_est / p_fast / p_slow / L_burst"]
    Est --> L1Check{"Layer 1: 物理硬护栏<br/>绝对抖动死区 + 拥塞退让检查"}

    L1Check -- "真拥塞触发<br/>(ΔRTT > ΔD_guard)" --> Backoff["立即乘性退让 x *= backoff<br/>屏蔽 ML 正向 Δx，重置 SPSA"]
    L1Check -- "正常通道" --> L2["Layer 2: 解析物理基线<br/>x_base(dial, net_q, jitter)<br/>y_base = analytic_redundancy(p_eff, L_b, K, dial)"]

    L2 --> L3{"Layer 3: Residual ML 调度器<br/>12→32→16→2 纯 Rust f32 推理<br/>(< 1 μs, ~4 KiB)"}
    Est --> Feat["12 维归一化特征 + OOD 检查"]
    Feat --> L3

    L3 -- "OOD 熔断 / NaN / 效用回退" --> Fallback["原子回退至纯数学基线<br/>(Δx = 0, Δy = 0) + 可选低频 SPSA"]
    L3 -- "正常输出有界残差<br/>|Δx| ≤ 0.25, |Δy| ≤ 0.15" --> Gate["Layer 1 终态硬门控<br/>1) p_eff < 0.001 ⇒ 强制 y = 0<br/>2) x ∈ [0.55, x_max], y ∈ [0, y_max]"]

    Backoff --> Out["OptimizerDecision<br/>(x, y, cwnd_bytes, pacing_rate_bps)"]
    Fallback --> Gate
    Gate --> Out
```

**核心融合公式**：

$$x = \text{clip}\!\Big(x_{\text{base}} + \Delta x_{\text{ML}},\; x_{\min},\; x_{\max}(\text{dial})\Big)$$

$$y = \begin{cases} 0, & p_{\text{eff}} < 0.001 \quad (\text{强制 0 丢包抑制硬门控}) \\ \text{clip}\!\Big(y_{\text{base}} + \Delta y_{\text{ML}},\; 0,\; y_{\max}(\text{dial})\Big), & p_{\text{eff}} \ge 0.001 \end{cases}$$

其中残差幅值在网络输出层由 $\tanh$ 硬限幅：$|\Delta x_{\text{ML}}| \le 0.25$，$|\Delta y_{\text{ML}}| \le 0.15$。

---

## 3. 绝对抖动死区与现实链路场景建模

### 3.1 绝对抖动死区（Absolute Jitter Deadzone）数学模型

为彻底解决低 $D_0$ 链路（回环、内网、短距专线）与 Wi-Fi 非拥塞微抖动下的误退让，将原本的纯比例护栏升级为**比例阈值与绝对抖动死区的双下界包络**：

1. **鲁棒抖动估计（MAD）**：在 `UtilityOptimizer::rtt_window`（容量 48）上计算中位数绝对偏差：
   $$\text{MAD}_{\text{rtt}} = \text{median}_i\!\big(|\text{RTT}_i - \text{median}(\text{RTT})|\big)$$
   相比标准差，MAD 对单次 GC / 调度尖峰免疫，不会因偶发离群值撑大死区。
2. **绝对抖动死区下界**：
   $$Q_{\text{abs\_floor}}(D_0, \text{MAD}_{\text{rtt}}) = \max\!\Big(Q_{\min\_\text{sys}},\; \kappa \cdot \text{MAD}_{\text{rtt}}\Big)$$
   推荐默认参数：$Q_{\min\_\text{sys}} = 3000\ \mu\text{s}$（$3\text{ ms}$，覆盖 Linux 定时器 + NIC 中断合并 + 轻度 Wi-Fi 抖动），$\kappa = 2.8$（等效于正态分布约 $1.9\sigma$，且对上限做 `min(..., 25_000.0)` 封顶以防 Bufferbloat 场景下死区无限膨胀）。
3. **有效排队护栏阈值**：
   $$\Delta D_{\text{guard}}(\text{dial}, D_0, \text{MAD}_{\text{rtt}}) = \max\!\Big(q_{\text{guard}}(\text{dial}) \cdot D_0,\; Q_{\text{abs\_floor}}(D_0, \text{MAD}_{\text{rtt}})\Big)$$
   其中 $q_{\text{guard}}(\text{dial})$ 沿用 `optimizer.rs` 的分段定义（`dial = -100` 为 `0.10`，`dial = 0` 为 `0.18`，`dial = +100` 为 `0.50`）。
4. **死区扣除后的净排队超额率**（同时作为拥塞触发条件和 ML 特征参考）：
   $$q_{\text{excess}} = \frac{\max\!\big(0,\; (\text{RTT} - D_0) - Q_{\text{abs\_floor}}\big)}{\max(D_0,\; 1000\ \mu\text{s})}$$

**边界验证**：
- 回环链路（$D_0 = 0.5\text{ ms}$，$\text{MAD} = 0.2\text{ ms}$）：旧阈值 $0.10 \times 0.5 = 0.05\text{ ms}$（极易误触发）；新阈值 $\Delta D_{\text{guard}} = 3.0\text{ ms}$，完全屏蔽系统微抖动。
- 跨洲链路（$D_0 = 150\text{ ms}$，$\text{MAD} = 1.5\text{ ms}$，`dial = 0`）：$q_{\text{guard}} \cdot D_0 = 27\text{ ms} > 4.2\text{ ms}$，无缝退化为经典相对比例护栏。
- Wi-Fi 链路（$D_0 = 25\text{ ms}$，$\text{MAD} = 5\text{ ms}$，`dial = 0`）：$Q_{\text{abs\_floor}} = 14\text{ ms} > 4.5\text{ ms}$，显著减少 CSMA/CA 聚合抖动引起的虚假降窗。

### 3.2 现实链路场景指纹与最优策略特征

离线仿真器与训练数据流水线必须覆盖以下 7 类典型真实链路，避免模型过拟合到单一 `50 Mbps / 40 ms` 合成环境：

| 场景编号 | 链路类型 | $D_0$ 范围 | 物理丢包 $p$ 与突发 $L_b$ | 延迟抖动特征 | 数学基线短板 | 最优残差修正方向 $(\Delta x, \Delta y)$ |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| S0 | 回环 / 同机房专线 | 0.3–3 ms | $p = 0$ | OS 尖峰 0.2–2 ms | 纯比例阈值误降窗 | $\Delta x \in [0, +0.10]$，$\Delta y = 0$（硬门控） |
| S1 | 跨洲干净光纤 (Clean) | 30–180 ms | $p = 0$ | 极低（< 2 ms） | 接近最优 | $\Delta x \approx 0$，$\Delta y = 0$（硬门控） |
| S2 | 随机轻度丢包 (Random) | 20–120 ms | $p = 1\%\text{–}5\%,\; L_b \approx 1.0$ | 低–中 | `dial > 0` 时略微过度保守 | $\Delta x \in [+0.02, +0.08]$，$\Delta y \in [-0.03, +0.02]$ |
| S3 | Wi-Fi 高抖动共享信道 | 10–60 ms | $p = 0\%\text{–}3\%,\; L_b = 1.0\text{–}1.8$ | 极高非拥塞尖峰（$D_{p95} - D_{\text{avg}}$ 大） | 易将 Wi-Fi 抖动误判为排队拥塞 | 识别高 `jitter_ratio` + 低持续排队：$\Delta x \in [+0.05, +0.15]$ 稳住吞吐 |
| S4 | 晚高峰公网 GE 突发 | 35–150 ms | $p = 6\%\text{–}12\%,\; L_b = 2.5\text{–}4.5$ | 中–高 + 间歇排队 | 正态近似对重尾 GE 突发略欠保护 | `dial <= 0` 时 $\Delta y \in [+0.03, +0.10]$，适当微压 $\Delta x$ 保低尾延迟 |
| S5 | 弱网移动蜂窝 (4G/5G) | 40–200 ms | $p = 5\%\text{–}15\%,\; L_b = 1.8\text{–}3.5$ | 高抖动 + 深缓冲 Bufferbloat | 拥塞与随机丢包耦合 | 压低 $\Delta x \in [-0.15, -0.05]$ 控队，同时精准补偿 $\Delta y$ |
| S6 | ISP Token-Bucket 限速器 | 20–100 ms | $x \le 1$ 时 $p \approx 0$；$x > 1$ 时悬崖式丢包 | 低排队 + 高 `rank_deficit` 突增 | 误把限速掉包当无线随机丢包，狂加 FEC 导致雪崩 | 识别“低排队 + $x$ 越界即丢包”指纹：$\Delta x \in [-0.18, -0.06]$ 压回桶速率，$\Delta y \in [-0.12, -0.04]$ 抑制无效冗余 |

---

## 4. 三大 ML 路线深度对比与选型结论

### 4.1 路线 A（推荐一期落地）：离线反事实仿真 + Colab Residual MLP

- **模型结构**：极轻量全连接残差网络 `ResidualSchedulerNet`：`12 → 32 → 16 → 2`，隐层使用 `SiLU`（或 `ReLU`），输出层经 `tanh` 映射到有界残差区间：
  $$\Delta x = 0.25 \cdot \tanh(o_0), \quad \Delta y = 0.15 \cdot \tanh(o_1)$$
- **参数量与内存占用**：
  - 权重与偏置总数：$12\times 32 + 32 + 32\times 16 + 16 + 16\times 2 + 2 = 978$ 个 `f32`；
  - 含 12 维输入标准化均值/标准差（24 个 `f32`），总计 **1,002 个 `f32` = 4,008 字节（3.91 KiB）**，远低于 8 KiB 静态内存预算。
- **推理延迟与部署形态**：
  - 纯 Rust 静态 `[f32; N]` 数组硬编码在 `crates/adtp/src/ml_weights.rs`（`cargo` feature `ml-scheduler` 可选开关），**零外部依赖、零堆分配、无需 ONNX/PyTorch 运行时**；
  - 单次前向计算约 ~1,000 次 FMA，在 x86_64 服务端耗时 **< 0.3 μs**，在 Android ARM64 客户端耗时 **< 0.8 μs**，且每个 RTT 仅触发一次（非逐包触发），CPU 开销可忽略不计（< 0.01%）。
- **为什么首选 Residual MLP 而非蒸馏 GBDT**：
  - GBDT（如 32 棵深度 4 的树）虽同样可导出为纯 Rust `if/else` 代码，但在特征空间存在阶梯状不连续跳变（易引起控制量振荡），且分支预测开销高于紧凑循环的 `f32` 向量点积；MLP 输出连续光滑（$C^\infty$），天然契合连续控制变量 $(x, y)$，并易于被 LLVM 自动向量化（NEON / AVX2）。

### 4.2 路线 B（二期进阶）：离线 RL / Contextual Bandit（IQL / CQL）+ 真实轨迹回放

- **适用动机**：路线 A 的反事实监督标签假设单步稳态最优，对于存在多步状态转移耦合的场景（如 Token-Bucket 令牌耗尽后的跨 RTT 恢复、5G 基站吞吐骤降的预判），序贯决策模型更具上限。
- **技术路径**：
  1. 在 Mahimahi / CellReplay / Microsoft PLC 公开真实网络轨迹上运行 `calibox-adtp` 采集 $(s_t, a_t, r_t, s_{t+1})$ 离线轨迹数据集，其中即时奖励 $r_t = U_t - \lambda_{\text{var}} |a_t - a_{t-1}|$（加入控制平滑惩罚）；
  2. 在 Colab 上使用 **IQL（Implicit Q-Learning）** 或 **CQL（Conservative Q-Learning）** 训练策略网络（避免离线 RL 对未见动作的高估外推）；
  3. 策略头依然保留 **Residual MLP (`16 → 32 → 16 → 2`)**（在 12 维特征基础上增加 4 维滑动窗口一阶差分特征 $\dot{p}, \dot{q}, \dot{G}, \Delta x_{t-1}$），复用完全相同的 Rust 静态权重导出工具链。

### 4.3 路线 C（在线无模型方法）：2-Point SPSA / Contextual Bandit 对比与切换边界

- **优势**：零离线训练成本，对从未见过的异构信道（例如卫星链路、特殊 QoS 策略）具备渐近自适应能力。
- **劣势**：无先验知识，每次连接冷启动或网络切换都要重新探测 10–16 RTT，且梯度方差高。
- **协同切换边界（ML + SPSA 互补）**：
  - **常规稳态 / 分布内**：启用 `Analytic Baseline + Residual MLP`，关闭主动 SPSA 扰动，实现 1 RTT 级零抖动瞬时逼近最优点；
  - **OOD 触发 / 长周期效用漂移**：当 OOD 熔断器触发，或连续 20 RTT 实测效用低于预期基线超过 8% 时，冻结 ML 输出（$\Delta x = 0, \Delta y = 0$），自动唤醒低频 SPSA（冷却期 8 RTT）作为在线自适应兜底。

### 4.4 三路线综合选型对比

| 维度 | 路线 A：Residual MLP（一期推荐） | 路线 B：离线 RL IQL/CQL（二期进阶） | 路线 C：纯在线 SPSA（现有兜底） |
| :--- | :--- | :--- | :--- |
| 收敛速度 | **1–2 RTT 瞬时逼近** | 1–3 RTT（含时序预判） | 10–16 RTT 慢收敛 |
| 主动探测抖动 | **零额外扰动** | 零额外扰动 | 存在 $\pm c_x, \pm c_y$ 探测微抖动 |
| 静态内存占用 | **~4.0 KiB** | ~5.5 KiB | < 200 B |
| 单次推理延迟 | **< 1 μs（纯 Rust f32）** | < 1.5 μs（纯 Rust f32） | < 0.2 μs |
| OOD 鲁棒性 | 依赖硬护栏 + OOD 熔断回退 | 保守 Q 约束 + 硬护栏 | 天然渐近适应 |
| 训练与迭代成本 | **低**（Colab T4 约 2–5 分钟） | 中高（需真实轨迹回放集群） | 无离线训练 |
| 落地阶段 | **一期立即落地** | 二期真实轨迹上线后演进 | 作为 OOD 熔断兜底长期保留 |

---

## 5. 12 维特征契约与 Rust 接口对齐

所有 12 维输入特征严格映射自 `UtilityObservation` 与 `UtilityOptimizer` 现有内部状态（`crates/adtp/src/optimizer.rs`），无需改动线缆协议 `Frame::FecAck`：

| 索引 | 特征名 | 计算公式（全部归一化至近似 $[-1, 1]$ 或 $[0, 1]$） | 来源字段 | 物理意义 |
| :---: | :--- | :--- | :--- | :--- |
| 0 | `dial_norm` | `dial as f32 / 100.0` | `self.dial` | 用户效用偏好旋钮 |
| 1 | `p_fast` | `p_fast.clamp(0.0, 0.5) * 2.0` | `self.p_fast`（RFC 9265） | 瞬态物理丢包率 |
| 2 | `p_slow` | `p_slow.clamp(0.0, 0.5) * 2.0` | `self.p_slow`（RFC 9265） | 稳态物理丢包率 |
| 3 | `l_burst_norm` | `(l_burst.clamp(1.0, 8.0) - 1.0) / 7.0` | `self.l_burst` | GE 平均突发丢包长度 |
| 4 | `net_q_ratio` | `((rtt_us - d0_us) / d0_us.max(100.0)).clamp(0.0, 3.0) / 3.0` | `obs.rtt_us`, `self.d0_us` | 相对排队延迟比例 |
| 5 | `jitter_ratio` | `((d_p95_us - d_avg_us) / d0_us.max(100.0)).clamp(0.0, 3.0) / 3.0` | `obs.d_p95_us`, `obs.d_avg_us` | 尾延迟抖动离散度（区分 Wi-Fi） |
| 6 | `delay_inflation` | `((d_avg_us - d0_us) / d0_us.max(100.0)).clamp(0.0, 3.0) / 3.0` | `self.d_avg_us`, `self.d0_us` | 平均端到端延迟膨胀率 |
| 7 | `rank_deficit_ratio` | `(rank_deficit as f32 / window_k.max(4) as f32).clamp(0.0, 2.0) / 2.0` | `obs.rank_deficit`, `self.window_k` | FEC 秩亏缺程度（解码失败压力） |
| 8 | `goodput_ratio` | `(goodput_bps / g_max_bps.max(1.0)).clamp(0.0, 1.25) / 1.25` | `obs.goodput_bps`, `self.g_max_bps` | 当前有效吞吐利用率 |
| 9 | `d0_log_norm` | `((d0_us.max(200.0).log10() - 2.301) / 3.2).clamp(0.0, 1.0)` | `self.d0_us` | 对数绝对 RTT 尺度（0.2 ms ~ 316 ms） |
| 10 | `x_base_norm` | `((x_base - 1.0) / 0.8).clamp(-1.0, 1.0)` | 解析基线 $x_{\text{base}}$ | 基线在途预算锚点 |
| 11 | `y_base_norm` | `(y_base / 0.60).clamp(0.0, 1.0)` | `analytic_redundancy(...)` | 基线冗余率锚点 |

**导出 Rust 函数签名**（由 `train_scheduler_colab.py` 自动生成至 `ml_weights.rs`）：

```rust
/// 纯 Rust 无依赖残差推理函数；遇到 NaN/Inf 或 OOD 特征越界时自动返回 (0.0, 0.0)。
pub fn infer_residual(features: &[f32; 12]) -> (f32, f32);

/// 带物理硬门控的完整融合入口：强制 0 丢包抑制与区间钳位。
pub fn apply_residual(
    x_base: f64,
    y_base: f64,
    features: &[f32; 12],
    dial: i8,
    p_eff: f64,
) -> (f64, f64);
```

---

## 6. Colab 训练与数据流水线设计

### 6.1 离线数据采集（`adtp_sim` 批量导出）

扩展 `adtp_sim` 增加 `--export-dataset <path.csv|jsonl>` 离线模式（不在本次修改范围，待并行任务合并后接入），按以下笛卡尔积 + 随机扰动采样 **10 万+ 条反事实最优样本**：
- **7 大信道族**：Clean / Random(1%–6%) / GE Burst(4%–12%, $L_b \in [2, 5]$) / Wi-Fi Jitter($\sigma \in [5, 25]\text{ ms}$) / Mobile Weak(5%–15% + Bufferbloat) / Policer(Token-Bucket 陡崖限速) / Severe Loss(15%–25%)；
- **全挡位 `dial`**：均匀覆盖 `[-100, 100]`（含重点加密采样 `{-100, -50, 0, +50, +100}`）；
- **物理参数随机化**：$D_0 \in [0.5, 200]\text{ ms}$、带宽 $C \in [5, 500]\text{ Mbps}$、窗口 $K \in \{8, 16, 32\}$；
- **反事实标签求解**：对每个样本在细粒度 $(x, y)$ 网格（如 $15 \times 13 = 195$ 点）上求解理论最优 $(x^*, y^*)$ 及 $U_{\text{grid}}$，记录当前观测特征 `f0..f11` 与残差目标 $\Delta x^* = \text{clip}(x^* - x_{\text{base}}, -0.25, 0.25)$、$\Delta y^* = \text{clip}(y^* - y_{\text{base}}, -0.15, 0.15)$。

### 6.2 训练目标与损失函数

在 Google Colab（T4/A100 GPU 约 2–5 分钟，纯 CPU 约 1–2 分钟）上使用 `AdamW + CosineAnnealingLR` 训练：

$$\mathcal{L} = \text{Huber}_\delta(\Delta \hat{x}, \Delta x^*) + w_y \cdot \text{Huber}_\delta(\Delta \hat{y}, \Delta y^*) + \lambda_{\text{clean}} \cdot \mathbb{I}(p_{\text{eff}} < 0.001) \cdot (\Delta \hat{y})^2$$

- 使用 Huber Loss（$\delta = 0.05$）防止极端噪声仿真样本主导梯度；
- 权重 $w_y = 1.5$ 提高冗余率残差的拟合精度；
- 显式加入 0 丢包抑制正则项 $\lambda_{\text{clean}} = 5.0$，使网络在干净链路上自然趋近 $\Delta \hat{y} \to 0$，与推理端硬门控形成双重保险。

### 6.3 消融评估与权重导出闭环

1. **消融对比基准**：在独立验证集上按 6 大信道分类对比：
   - `Pure Analytic`（仅 Layer 2 基线）
   - `Analytic + SPSA`（当前线上版本）
   - `Analytic + Residual MLP`（一期目标）
   - `Retransmit BBRv3`（零 FEC 对比基线）
   核心验收指标为 **Mean / Min Optimization Efficiency**（$U_{\text{algo}} / U_{\text{grid}}$）与 **Clean Link Redundancy**（严格 $0.00\%$）。
2. **一键导出编入**：`train_scheduler_colab.py` 训练完成后自动生成 `ml_weights.rs`，开发者将其拷入 `crates/adtp/src/ml_weights.rs` 并运行 `cargo test -p calibox-adtp --features ml-scheduler` 验证数值一致性与 0 丢包单元测试。

---

## 7. 安全护栏、性能预算与灰度上线清单

### 7.1 运行时硬护栏矩阵

| 护栏项 | 触发条件 | 强制动作 | 是否可被 ML 覆盖 |
| :--- | :--- | :--- | :---: |
| **0 丢包强制抑制** | `effective_loss() < 0.001` | 强制 $\Delta y = 0, y = 0$（即使 `dial = -100`） | 不可 |
| **绝对抖动死区拥塞退让** | $(\text{RTT} - D_0) > \Delta D_{\text{guard}}$ | 立即执行 `x *= backoff`（0.80/0.90），屏蔽正向 $\Delta x$ | 不可 |
| **输出幅值与边界钳位** | 每次推理 | $|\Delta x| \le 0.25$, $|\Delta y| \le 0.15$；$x \in [0.55, x_{\max}]$，$y \in [0, y_{\max}]$ | 不可 |
| **OOD 输入熔断** | 任意特征为 `NaN/Inf` 或超出合法物理区间 | 原子返回 `(0.0, 0.0)`，回退纯数学优化器 | 不可 |
| **效用退化回退** | 连续 20 RTT 实测效用低于滑窗预期 > 8% | 关闭 ML 残差分支，唤醒低频 SPSA 兜底 | 不可 |
| **RFC 9265 丢包诚实性** | 每次 `FecAck` 解析 | `phys_lost` 严格来自物理缺口 + `fec_ranges`，绝不扣除 FEC 恢复包 | 不可 |

### 7.2 延迟与内存预算

- **静态权重体积**：`1,002 × 4 B = 4,008 B`（**3.91 KiB < 8 KiB 上限**），位于 `.rodata` 只读段，多连接共享零拷贝。
- **每连接额外内存**：`0 B` 堆分配（推理全部在栈上完成，临时缓冲 `[f32; 32]` + `[f32; 16]` = 192 B）。
- **单次推理耗时**：~1,000 FLOPs，Linux x86_64 < 0.3 μs，Android ARM64 < 0.8 μs；按 40 ms RTT 计，每秒仅 25 次推理，总 CPU 占用 < 0.002%。

### 7.3 四阶段灰度上线清单

- [ ] **Stage 0（离线仿真门禁）**：在 7 大信道 × `dial ∈ {-100, -50, 0, +50, +100}` 仿真矩阵中，Residual MLP 的 Mean Efficiency ≥ 96%、Min Efficiency ≥ 90%，且 Clean 链路冗余严格 0.00%。
- [ ] **Stage 1（Shadow Mode 影子推理）**：线上默认运行纯数学优化器，后台同步调用 `infer_residual` 记录 $(\Delta x, \Delta y)$ 分布与 OOD 触发率，验证零 panic、零异常尖峰且推理 P99 < 2 μs。
- [ ] **Stage 2（Canary 10% 灰度）**：通过 `ClientConfig` / `ServerConfig` 开关对 10% 流量启用 ML 残差修正，对比晚高峰 P95 延迟、Goodput、FEC 冗余带宽比与 ARQ 回退率。
- [ ] **Stage 3（全量发布与一键回滚）**：确认各项核心指标优于基线且 OOD 熔断率 < 1% 后默认开启，保留运行时配置开关支持秒级回退至纯数学优化器。
