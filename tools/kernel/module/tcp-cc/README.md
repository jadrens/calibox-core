# Android 拥塞控制内核模块

arm64 在 6.0 之前没有 BPF 跳板，无法加载 [tcp-cc](../../ebpf/tcp-cc/README.md) 的任何对象，包括 `cc-v515.bpf.o`。这里为 5.15 GKI 手机提供两个内核模块：

| 模块 | 提供的算法 | 说明 |
|---|---|---|
| `tcp_cbcc.ko`（默认） | `cb_bbr`、`cb_bbr_cons`、`cb_bbr_aggr`、`cb_bbr_insane`、`cb_brutal` | 直接编译 `../../ebpf/tcp-cc/cc.bpf.c`，不改源码 |
| `tcp_bbr.ko` | `bbr` | 内核源码自带的 BBR，不修改 |

`tcp_cbcc.ko` 使用 6.0–6.9 的两参数 `cong_control` 路径，由模型直接设置 pacing，没有 tcp-cc 中 5.15 对象的限制。`shim/` 把 BPF 头文件换成内核头文件，`cbcc_module.c` 代替 BPF 映射和钩子：

| eBPF 版 | 模块版 |
|---|---|
| BBRv3 模型、四个档位、ECN、热启动、Brutal | 相同源码 |
| `CBCC_OPT`，`IPPROTO_TCP` 级 | 相同结构，改在 `IPPROTO_IP` 级（IPv6 套接字也是），由 `nf_register_sockopt` 接收。格式错误返回 `EINVAL` |
| 设置后切换算法仍保留 | 保留到下次初始化使用一次，再次切换前需重新设置，calibox 每次都会设置 |
| `ctl.py` | `/proc/calibox_cc`，仅 root |
| 其他程序的 `TCP_BRUTAL_PARAMS` | 不支持，Brutal 速率只能由 `CBCC_OPT` 设置 |
| 固定的历史表 | 卸载模块即清空。表满时先淘汰没有节点作用域的路径，即其他应用的连接，再淘汰 calibox 的 |

```sh
cat /proc/calibox_cc                                     # 各档位参数和历史峰值，不含地址
echo "aggressive warm_cwnd_cap 1024" > /proc/calibox_cc   # 原始值，增益以 1/256 为单位
echo reset > /proc/calibox_cc                            # 恢复默认参数
echo forget > /proc/calibox_cc                           # 清空历史
echo release > /proc/calibox_cc                          # 把已建立的连接交给系统默认算法，连接不断开
```

calibox 需包含 `IPPROTO_IP` 回退（`feat/android-cbbr-options`）才能传递档位以外的设置。

## 适用内核

`5.15.189-android13-8-00012-g742fd6fce289-ab14327796`（Redmi K60 Pro）。系统更新后内核改变，需要重新构建，`load.sh` 会拒绝在其他内核上加载。

## 构建

只在电脑上运行，不接触手机。

```sh
KSRC=<kernel/common 检出> CLANG=<clang-r450784e 目录> KCONFIG=<手机的 /proc/config.gz 解压> \
REF_KO=<手机上任一 .ko> BTF=<手机的 /sys/kernel/btf/vmlinux> ./build.sh        # 产物 build/tcp_cbcc.ko 和 build/tcp_bbr.ko
```

- 源码须检出 `uname -r` 中 `g` 后的提交。
- 编译器须与内核的 `CONFIG_CC_VERSION_TEXT` 完全一致。内核强制 CFI，不匹配的编译器可能产生能加载但会崩溃的模块。
- `olddefconfig` 后的配置须与手机一致，否则停止。
- 符号 CRC 取自源码中的 `android/abi_gki_aarch64.xml`。
- `tcp_bbr.ko` 用到的 `minmax_running_max` 未被 GKI 导出，模块内带一份私有实现。
- `check.py` 静态检查导入符号、CRC、CFI，以及与参考模块的 `struct module` 大小和 vermagic。通过不代表运行时没有问题。

- `layout.py` 逐字段比较模块与手机内核 BTF 的结构体布局，需要 `bpftool`。

## 模拟器测试

`test/run.sh` 用 QEMU 启动与手机相同构建的 GKI `Image`。加载到手机前应先通过。

```sh
export IMAGE=<Image> CC=<NDK 的 aarch64-linux-android33-clang>
./test/run.sh          # tcp_bbr.ko
./test/run.sh cbcc     # tcp_cbcc.ko，functional、network、paths、release、stress 五台虚拟机并行，约 50 秒
```

2026-12-23 全部通过，无 CFI 失败、Oops、KFENCE 或 WARNING。`cbcc` 的覆盖范围和结果：

- functional：四个档位的 IPv4/IPv6 传输、参数覆盖、重启模型、清除设置、错误输入、非特权使用、在线调参。
- network：netem 100 Mbit/s、20 ms。无丢包 11.2 MB/s；1% 丢包 `cb_bbr` 10.0、`cubic` 2.8 MB/s；`cb_brutal` 目标 5 MB/s 实际 4.82；热启动首窗 181 包；2% 随机 ECN 标记时 1.2 MB/s，关闭响应后 11.9 MB/s。随机标记不反映真实队列，只用来确认响应生效。
- paths（2026-12-24 新增）：每 6.5 秒发送 1 秒数据时不以 ProbeRTT 开始；其他应用的 200 个目标填满历史表后，calibox 路径仍能热启动。2026-12-23 构建的模块两项都不通过。
- release（2026-12-24 新增）：40 个无主的卡死连接、一个监听、一个未使用的套接字和一个正在传输的连接占用模块时，全部交给 `cubic` 并立即卸载，传输不中断，内容一致。
- stress：24 个进程反复建连、切换算法、重置和断开，同时调参，共 6 轮加载和卸载。

2026-12-24 起包含 `cc.bpf.c` 的两级最小 RTT 窗口，四组全部通过。1% 丢包下新旧模块各测 48 次，`cb_bbr` 平均 8.3 和 8.4 MB/s，单次在 4.7–10.3 MB/s 之间，没有差别。`network` 的 ECN 对比受随机标记影响，旧模块 3 次中有 1 次未通过，新模块 4 次都通过。

## 真机测试

2026-12-23 在 Redmi K60 Pro 上，两个模块均完成加载、16 MiB 回环传输和卸载，`tcp_cbcc.ko` 覆盖四个 BBR 档位，手机未重启，默认算法保持 `cubic`。测试程序为 `test/transfer.c`。未测长时间运行。2026-12-24 的构建于当日加载，四个 BBR 档位回环传输通过，未测真实网络。

## 不重启卸载或更换

只要有套接字使用模块，`rmmod` 就会失败。`unload.sh` 先把它们全部交给系统默认算法再卸载，连接不断开：

- `release`（`release.c`）用 `pidfd_getfd` 处理各进程持有的套接字，包括监听和未连接的。
- `/proc/calibox_cc` 的 `release` 处理模块记录的连接，包括已没有进程持有的。系统默认仍是 `cb_*` 时返回 `EBUSY`。

不要用 `ss -K` 或 `SOCK_DESTROY` 腾空模块。5.15 的 `tcp_abort` 会清空正在关闭的连接的发送队列而不结束它，连接从此没有定时器，一直占用模块到重启。Android 切换网络时也会产生这种连接。

2026-12-24 及更早的模块没有 `release` 命令，存在这种连接时仍需重启一次才能换下。

## 内置到 calibox

默认不内置。把模块以手机的 `uname -r` 命名，放进一个目录，编译时用 `CALIBOX_KERNEL_MODULES` 指定。可以放多个内核的模块：

```sh
mkdir -p modules
cp build/tcp_cbcc.ko modules/5.15.189-android13-8-00012-g742fd6fce289-ab14327796.ko
CALIBOX_KERNEL_MODULES=$PWD/modules cargo build --release --target aarch64-linux-android
```

模块内只记录了内核的提交，因此完整版本取自文件名。提交不一致时编译失败。

calibox 启动或重载时，以下条件全部满足才加载：

- 配置中有节点使用 `cb_bbr*` 或 `cb_brutal`。
- 有 root，`uname -r` 与文件名完全一致。
- 内核中还没有 `cb_bbr`。
- 同一个模块没有造成过异常重启，本次开机后也没有被手动卸载。

加载前后的状态写入数据目录的 `kernel-module`。重启后如果加载没有完成，或 `sys.boot.reason` 不是正常重启（如 `kernel_panic`、`watchdog`、长按电源键），就不再加载这个模块。原因未知时也按异常处理。换成新编译的模块会重新尝试，也可以删除该文件。没有加载时，警告 `tcp_cc.not_loaded` 会说明原因。

更新 calibox 不会替换正在使用的旧模块，重启手机或先运行 `unload.sh` 后才会加载新的。

`test/autoload.sh` 在模拟器中测试以上行为。

## 手动加载

需要 root，不需要解锁 Bootloader。模块只进入内存，不写任何分区，重启即消失。

```sh
adb push build/tcp_cbcc.ko build/release load.sh unload.sh /data/local/tmp/
# 在手机的 root shell 中
sh /data/local/tmp/load.sh
sh /data/local/tmp/unload.sh
```

- 该内核 `panic_on_oops=1`，模块出错会直接重启手机。临时获取的 root 在重启后需要重新获取。
- 不要刷写分区。稳定之前不要放进 `/data/adb/service.d` 自动加载。
- `setcc.sh` 是设置系统默认算法的交互菜单，也可直接运行 `setcc.sh cb_bbr` 或 `setcc.sh status`。设为默认后影响所有应用的新连接，模块出错时波及面更大，重启后恢复。calibox 按连接选择，不需要改默认。
