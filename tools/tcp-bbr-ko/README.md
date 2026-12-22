# Android BBR 内核模块

为没有编译 BBR 的 Android GKI 内核构建 `tcp_bbr.ko`。算法直接取自对应内核源码的 `net/ipv4/tcp_bbr.c`，不做修改。这是内核自带的 BBR，不含 [tcp-cc](../tcp-cc/README.md) 的档位、热启动和参数覆盖。

arm64 在 6.0 之前没有 BPF 跳板，无法加载 tcp-cc 的任何对象，包括 `cc-v515.bpf.o`，因此 5.15 手机只能走内核模块。

## 适用内核

`5.15.189-android13-8-00012-g742fd6fce289-ab14327796`（Redmi K60 Pro）。系统更新后内核改变，需要重新构建，`load.sh` 会拒绝在其他内核上加载。

## 构建

只在电脑上运行，不接触手机。

```sh
KSRC=<kernel/common 检出> CLANG=<clang-r450784e 目录> KCONFIG=<手机的 /proc/config.gz 解压> \
REF_KO=<手机上任一 .ko> BTF=<手机的 /sys/kernel/btf/vmlinux> ./build.sh        # 产物 build/tcp_bbr.ko
```

- 源码须检出 `uname -r` 中 `g` 后的提交。
- 编译器须与内核的 `CONFIG_CC_VERSION_TEXT` 完全一致。内核强制 CFI，不匹配的编译器可能产生能加载但会崩溃的模块。
- `olddefconfig` 后的配置须与手机一致，否则停止。
- 符号 CRC 取自源码中的 `android/abi_gki_aarch64.xml`。
- `minmax_running_max` 未被 GKI 导出，模块内带一份私有实现。
- `check.py` 静态检查导入符号、CRC、CFI，以及与参考模块的 `struct module` 大小和 vermagic。通过不代表运行时没有问题。

- `layout.py` 逐字段比较模块与手机内核 BTF 的结构体布局，需要 `bpftool`。

## 模拟器测试

`test/run.sh` 用 QEMU 启动与手机相同构建的 GKI `Image`，以非特权用户通过回环 TCP 传输，并检查使用中拒绝卸载和反复加载。加载到手机前应先通过。2026-12-23 在上述内核的官方构建上通过：10 轮加载和卸载、40 次 16 MiB 传输（一半在传输中途切换到 BBR），无 CFI 失败、Oops 或 WARNING。回环没有丢包和真实延迟，不能说明实际网络下的效果，也不覆盖手机厂商模块。

```sh
IMAGE=<Image> CC=<NDK 的 aarch64-linux-android33-clang> ./test/run.sh
```

## 真机测试

2026-12-23 在 Redmi K60 Pro 上加载一次，以 shell 用户完成一次 16 MiB 回环传输后卸载，手机未重启，默认算法保持 `cubic`。未测真实网络和长时间运行。测试程序为 `test/transfer.c`。

## 加载

需要 root，不需要解锁 Bootloader。模块只进入内存，不写任何分区，重启即消失。

```sh
adb push build/tcp_bbr.ko load.sh unload.sh /data/local/tmp/
# 在手机的 root shell 中
sh /data/local/tmp/load.sh
sh /data/local/tmp/unload.sh
```

- 该内核 `panic_on_oops=1`，模块出错会直接重启手机。临时获取的 root 在重启后需要重新获取。
- 不要刷写分区。稳定之前不要放进 `/data/adb/service.d` 自动加载。
- 不要把 `bbr` 设为系统默认，由程序按连接选择。
- calibox 目前只在 `target_os = "linux"` 下设置拥塞控制，Android 版还不会使用本模块。
