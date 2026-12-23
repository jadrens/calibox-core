# calibox-linux

Linux 和 Android 共用本机源套接字归属查询。Linux 另外提供 GNOME 桌面代理管理。同步查询在阻塞工作线程执行，需要源地址与协议，TCP 另可提供对端地址以加快查询。

## 用法

```rust,no_run
use std::net::SocketAddr;
use anyhow::Result;
use calibox_linux::socket_owner;

fn process_name(source: SocketAddr, target: SocketAddr, network: &str) -> Option<String> {
    socket_owner(source, Some(target), network, true)?.name
}

#[cfg(target_os = "linux")]
fn serve(listen: SocketAddr, run_until_shutdown: impl FnOnce() -> Result<()>) -> Result<()> {
    let _guard = calibox_linux::system_proxy("http", listen)?;
    run_until_shutdown()
}
```

### 进程匹配

`socket_owner(source, target, network, inspect_process)` 的 `source` 为 TCP 入站对端或 UDP 数据报来源，`target` 为客户端套接字的对端地址，只用于 TCP，可为 `None`。HTTP、SOCKS 等代理的客户端连接的是监听地址，应传监听地址而非请求的目标。`network` 取 `tcp` 或 `udp`。返回 `Option<SocketOwner>`。传 `false` 只查套接字 UID。传 `true` 还会查找持有者，读取可执行路径和进程名后复核同一 fd 仍指向目标 inode。`process(source, network)` 只返回可执行路径，Android 上总是 `None`。

Android 从不返回可执行路径。应用的套接字直接由 UID 得到包名（`packages.list`，次要用户按 `uid % 100000`，共享 UID 取字典序最小的包名），GID 取 UID，不扫描 `/proc`。UID 没有包名（如隔离进程），或属于 root、shell 和系统服务时，才按下述方式查找进程名。

原生程序取可执行文件名。Android 的 `app_process`、`app_process32`、`app_process64` 或路径不可读时，读取 `/proc/<pid>/cmdline` 的首个 NUL 结尾字段，最多读取 1024 字节，保留 `:worker` 等后缀。名称无效或不可读时留空。详见 [Android 接入](../../docs/configuration.md#android)。

查询通过 `NETLINK_SOCK_DIAG` 读取当前网络命名空间的套接字，不可用时读取 `/proc/net/{tcp,tcp6,udp,udp6}`。TCP 先按完整四元组精确查询，未命中时按源端口遍历。随后通过 socket inode 查找 `/proc/<pid>/fd` 和 `/proc/<pid>/exe`，先查最近命中且 UID 相同的进程（最多 64 个，每个先查少量描述符），再从新到旧遍历全部进程。支持 IPv4、IPv6 和 IPv4 映射地址。UDP 优先精确匹配。只有源地址是回环地址或本机接口地址时，才会考虑同一地址族的通配绑定。未指定的源地址返回 `None`。

同一优先级命中多个 inode、找不到套接字或协议未知时返回 `None`。持有进程不可见或已退出时仍可返回套接字表记录的 UID。多个进程共享同一 socket 时，返回仍持有它的最早祖先进程。排查时检查客户端是否仍在运行、是否处于相同网络命名空间、当前用户能否读取对应的 fd 和 exe 链接，以及 procfs 的 `hidepid` 选项。

### GNOME 系统代理

`system_proxy(kind: &str, listen: SocketAddr) -> anyhow::Result<Guard>` 使用当前用户会话的 `gsettings`。请在监听成功后传入实际地址和非零端口。`0.0.0.0` 和 `::` 分别转换成 `127.0.0.1` 和 `::1`。

- `http` 同时设置 HTTP、HTTPS，临时关闭 HTTP 身份验证，清空 SOCKS、FTP 的主机项。
- `socks5` 设置 SOCKS，清空优先级更高的 HTTP、HTTPS、FTP 主机项。

先读取所有相关键，再逐项写入并回读验证，最后启用手动模式。配置失败或 `Guard` 析构时按逆序写回保存的 GVariant 值。恢复以 `gsettings get` 的原有效值为准，继承的默认值可能变成相同的显式值。某项恢复失败时会向标准错误输出诊断并继续恢复其余项。

同一进程同时只允许一个代理守卫。持有守卫直到服务结束，处理 Ctrl+C 和 SIGTERM 后正常返回，让 Rust 执行析构。调用 `std::process::exit`、进程中止或被 SIGKILL 强制结束会跳过析构。运行期间请避免其他程序同时改写这些键。

若出现读取或回读失败，在目标用户的图形会话中确认 `gsettings`、GNOME 桌面 schema、D-Bus 会话和 dconf 写入权限。可用以下只读命令检查模式及可写性。

```sh
gsettings get org.gnome.system.proxy mode
gsettings writable org.gnome.system.proxy mode
gsettings get org.gnome.system.proxy.http host
gsettings get org.gnome.system.proxy.socks host
```

## 开发检查

在工作区根目录执行。代理测试使用内存模拟命令，进程测试使用本地套接字和模拟的 procfs 记录。

```sh
cargo build -p calibox-linux
cargo test -p calibox-linux
cargo fmt -p calibox-linux --check
cargo clippy -p calibox-linux --all-targets -- -D warnings
```
