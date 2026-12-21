---
title: perf / 性能
sidebar_position: 3
---

# perf / 性能

```yaml
perf:
  profile: balanced
  ip-matcher: auto
  domain-matcher: auto
  checksum: auto
  salamander-xor: auto
  gf256-fec: auto
  relay-buffer-kb: 64
  splice-pipe-kb: 64
  tun-tcp-buffer-kb: 64
```

启动期按 CPU 特性（x86_64 AVX2/SSE2、aarch64 NEON）解析为函数指针分发，热路径无配置分支。

**`profile`**: `string`

默认 `balanced`。预设档位：`low-memory` | `balanced` | `max-throughput`。

**`ip-matcher`**: `string`

默认 `auto`。IP CIDR 规则匹配器：`auto` | `binary-search` | `dir24-8`（2 MiB `/24` 位图 + 溢出表）。

**`domain-matcher`**: `string`

默认 `auto`。域名规则匹配器：`auto` | `compact` | `fast`（Aho-Corasick + `RegexSet`）。

**`checksum`**: `string`

默认 `auto`。RFC 1071 校验和实现：`auto` | `scalar` | `simd`。

**`salamander-xor`**: `string`

默认 `auto`。Hysteria 2 Salamander 混淆异或实现：`auto` | `scalar` | `simd`。

**`gf256-fec`**: `string`

默认 `auto`。ADTP GF(2⁸) FEC 编解码实现：`auto` | `scalar` | `simd`。

**`relay-buffer-kb`**: `usize`

范围 `4..=1024` KiB。转发拷贝缓冲区大小。

**`splice-pipe-kb`**: `usize`

范围 `16..=1024` KiB。Linux `splice(2)` 管道缓冲区大小。

**`tun-tcp-buffer-kb`**: `usize`

范围 `8..=256` KiB。`smoltcp` 单 TCP 连接每缓冲区大小。

## 预设档位对比

| 字段 | `low-memory` | `balanced`（默认） | `max-throughput` |
| --- | :---: | :---: | :---: |
| `ip-matcher` (`auto`) | `binary-search` | `binary-search` | `dir24-8` |
| `domain-matcher` (`auto`) | `compact` | `fast` | `fast` |
| `checksum` / `salamander-xor` / `gf256-fec` (`auto`) | `simd` / `scalar` | `simd` / `scalar` | `simd` / `scalar` |
| `relay-buffer-kb` | `16` | `64` | `128` |
| `splice-pipe-kb` | `64` | `64` | `256` |
| `tun-tcp-buffer-kb` | `16` | `64` | `128` |
