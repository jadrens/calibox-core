---
title: "路由规则与协议嗅探"
sidebar_position: 2
---

# calibox-route

离线解析 Clash/Mihomo 风格的有序规则。调用方负责还原 Fake-IP、收集套接字 UID、进程名和路径、校验策略和执行出站。路由器只读取传入的元数据，创建时加载本地文件，匹配时不访问网络或文件系统。

## 接入 v1

```rust
use calibox_route::{Context, Router};
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let config = serde_json::json!({
        "route": [
            "AND,((NETWORK,TCP),(DOMAIN-SUFFIX,example.org)),web",
            "IP-CIDR,192.0.2.0/24,lab,no-resolve",
            "MATCH,default"
        ]
    });
    let rules: Vec<String> = serde_json::from_value(config["route"].clone())?;
    let router = Router::new(&rules, Path::new("./data"))?;
    let ctx = Context {
        host: "api.example.org".into(),
        ip: None,
        source: "192.0.2.20:12345".parse()?,
        port: 443,
        inbound: "mixed".into(),
        user: None,
        user_id: None,
        network: "tcp".into(),
        process: None,
    };
    assert_eq!(router.targets(), ["web", "lab", "default"]);
    assert_eq!(router.select(&ctx).as_deref(), Some("web"));
    Ok(())
}
```

- `Router::new(rules: &[String], data_dir: &Path) -> anyhow::Result<Self>` 编译全部规则。空行及以 `#` 开头的行会跳过。数据更新后重新创建实例。
- `Router::targets(&self) -> Vec<String>` 按首次出现顺序列出所有去重的策略名，包括 `MATCH` 之后的引用，可用于启动时校验。
- `Router::select(&self, ctx: &Context) -> Option<String>` 返回首条命中的策略名，未命中返回 `None`。调用方可共享 `Arc<Router>`。
- `source` 是客户端套接字地址，`port` 是目标端口，`network` 取 `tcp` 或 `udp`。目标 `host` 为原始域名或无方括号的 IP 字面量。Fake-IP 还原后传真实域名和 `ip: None`。目标 IP 规则优先使用 `ip`，其次解析 `host` 中的 IP 字面量。只有域名时目标 IP 规则不命中。加不加 `no-resolve` 都不会触发 DNS。
- `Context.process` 提供可执行路径。`select` 取文件名作为进程名。`select_with_owner(ctx, name, uid)` 使用显式进程名和 UID，适合 Android 的 `包名:子进程`。缺少哪个字段，对应的基础条件就返回假。`NOT` 仍对结果取反。
- `owner_lookup()` 汇总逻辑条件和本地规则集的查询需求。仅有 UID 条件时可跳过进程目录扫描。

## 规则语法

每条规则为一个字符串。普通规则使用 `类型,值,策略`，兜底用 `MATCH,策略`。逻辑子条件和规则集条目省略策略名。

| 条件 | 示例及行为 |
| --- | --- |
| 域名 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`。忽略 ASCII 大小写和末尾的点，后缀匹配根域名及其子域名 |
| 地址 | `IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`SRC-IP-CIDR6`，如 `IP-CIDR6,2001:db8::/32,lab,no-resolve` |
| 套接字 UID | `UID,1000/2000-2005,web`。十进制 `u32`，闭区间，斜杠分隔。Android 使用包含用户编号的完整 UID |
| 进程 | `PROCESS-NAME`、`PROCESS-PATH`、`PROCESS-NAME-REGEX`、`PROCESS-PATH-REGEX`，例如 `PROCESS-NAME,firefox,web` |
| 入站与协议 | `IN-NAME,mixed/tun,local`、`IN-USER,alice/bob,vip`（匹配 `users[].name` 或 HTTP/HTTPS/SOCKS5/Mixed 内联 `username`）、`IN-USER-ID,7/beta,vip`（匹配 `users[].id`）均按精确匹配，斜杠分隔；`NETWORK,UDP,datagram` |
| 端口 | `SRC-PORT,1000-2000,lab`、`DST-PORT,80/443/8000-8100,web`，范围包含两端 |
| 地理数据 | `GEOIP,CN,local,no-resolve`、`SRC-GEOIP,LAN,local`、`GEOSITE,video@cn,web` |
| 逻辑 | `AND,((NETWORK,TCP),(OR,((DST-PORT,443),(DST-PORT,80))),(NOT,((PROCESS-NAME,curl)))),web`。支持嵌套，NOT 只接受一个条件 |
| 本地集合 | `RULE-SET,lists/media.yaml,web`、`RULE-SET,ips,lab,no-resolve` |

域名和进程正则默认忽略大小写，使用 Rust `regex` 语法，不支持环视和反向引用。

## 本地数据

- 在 `data_dir` 放置 V2Ray/Xray protobuf 格式的 `geosite.dat` 和 `geoip.dat`。只需准备规则引用的数据。分组名忽略大小写，前缀 `!` 表示取反。GeoSite 支持关键字、正则、域名后缀、完整域名四类记录。多个属性按键名同时筛选，例 `video@cn@!ads` 要求包含 cn 且不含 ads。
- `GEOIP,LAN` 内置匹配私网、回环、链路本地、组播和未指定地址。其他分组优先查 DAT，缺失时依次查找 `Country.mmdb`、`GeoLite2-Country.mmdb`、`GeoIP2-Country.mmdb`、`geoip.mmdb`。支持 MaxMind 的 `country.iso_code`、sing-geoip 字符串和 Meta-geoip0 字符串或数组。
- `RULE-SET` 在数据目录内按给定文件名查找，也会尝试附加 `.yaml`、`.yml`、`.list`、`.txt`。支持 UTF-8 逐行文本、YAML 列表或带 `payload` 的 YAML 文件。可以混合精确域名、含根域名的 `+.example.org`、单层通配 `*.example.org`、CIDR 和无策略名的 classical 条件。集合内不允许递归引用其他集合。远程 provider 和二进制 MRS 需要调用方先转成本地文本。

```yaml
payload:
  - '+.example.org'
  - '203.0.113.0/24'
  - 'PROCESS-NAME,firefox'
```

## LuaJIT 选路

使用 `LUA,choose.lua,DIRECT` 加载返回函数的本地脚本。需要连接所属用户或进程时，分别在目标前插入 `uid` 或 `process`。每个路由器按规范路径缓存脚本闭包，所有线程共用一个 VM。引擎调用 `try_select` 取得脚本错误。`select` 和 `select_with_owner` 将脚本错误映射为 `REJECT`。脚本只能来自可信来源，运行时间和内存没有配额。完整示例和返回值见配置说明。

## 调试

在工作区执行 `cargo test -p calibox-route`。测试自行构造 DAT 和 MMDB 样本。用 `cargo test -p calibox-route public_contract_v1` 单独验证接口。

构造失败时用 `{err:#}` 查看错误链。规则序号从 1 开始，集合错误提供条目序号。匹配异常时检查更早的规则、还原后的域名、源地址与目标端口方向，以及平台是否提供进程路径。


---

# calibox-sniffer

协议嗅探模块，从新建 TCP 连接与 UDP 会话的首包负载中提取真实域名，用于路由匹配与可选目标覆盖。

## 支持协议

- `tls`：解析单记录及多记录分片 TLS ClientHello，提取 `server_name`（SNI）。
- `http`：解析 HTTP/1.x 请求首行与 `Host` 请求头，忽略端口与 IP 字面量。
- `quic`：解析 QUIC v1（RFC 9001）与 QUIC v2（RFC 9369）Initial 报文，按 DCID 派生 Initial 密钥、去除头部保护、解密 AEAD 负载、重组 `CRYPTO` 帧并提取 ClientHello SNI。

## 匹配与过滤

- 默认对未显式指定协议列表的启用配置开启 `http`（`80`、`8080-8880`）、`tls`（`443`、`8443`）、`quic`（`443`、`8443`）。
- 域名模式支持精确匹配（`example.com`）、单层通配（`*.example.com`）与后缀匹配（`+.example.com`），忽略大小写和末尾根点。
- `skip-src-address`、`skip-dst-address` 支持 CIDR 或单 IP。
- 嗅探到的域名若命中 `skip-domain` 或为非法/IP 字面量，则放弃本次嗅探并回退原始目标。
