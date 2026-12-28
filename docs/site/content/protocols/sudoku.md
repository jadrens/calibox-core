---
title: Sudoku
sidebar_position: 9
section: proxy
level: L4UT
description: 基于 4×4 数独线索编码与 X25519 零往返握手的代理协议．
---

# Sudoku

Sudoku（v2，协议标识 `tsudoku/1`）将线上每个字节编码为 4×4 数独盘面的线索，并在会话内部运行双向身份认证、重放保护与多路复用．Calibox 仅实现 Sudoku v2，不实现旧版 v1，也不实现规范中的反向代理（`expose`）．

与官方 `tsudoku` 和 Mihomo 的 Sudoku v2 互通．

## 工作方式

- **密钥与双向认证**：使用 X25519 公钥完成类 Noise 的 0-RTT 握手，双方不共享对称口令．客户端持有自己的 `private-key` 和服务端的 `server-key`（公钥）；服务端持有自己的 `private-key` 和每个用户的 `credential`（用户 UID 与公钥的组合）．
- **数独线索编解码**：4×4 数独共有 288 个合法盘面，每个会话按密钥与方向派生独立的字节到盘面映射表，并按 16384 个符号为一个周期轮换 5 格唯一模板（每字节占 10 bit，编码率 `4/5`），非数据符号（紧凑布局 768 个、低熵布局 32 个）按 `padding-rate` 随机穿插作填充．`table-type` 可选默认的紧凑布局 `prefer-ascii`（握手为可打印 ASCII，数据段为 10-bit 紧凑打包）或全程低熵 ASCII 布局 `prefer-entropy`．
- **多路复用（`tsumux`）**：TCP 连接默认复用在少量长连接会话池（`conns`）上，新开流无需额外握手往返．
- **UDP 传输（`udp-mode`）**：`on`（默认）在同一端口同时提供基于数独数据报封装的原生 QUIC UDP；`off` 通过 TCP 会话承载 UDP（UDP over TCP）；`force` 将 TCP 和 UDP 全部放入原生 QUIC 数据报（搭配 `httpmask` 时走 HTTP/3）．
- **HTTP 封装（`httpmask`）**：开启后将会话封装在普通 HTTP/1.1、HTTP/2 或 HTTP/3 请求体中，用于经过反向代理或 CDN 转发的场景．
- **回落（`fallback`）**：握手校验失败、时间戳超出窗口或发生重放时，服务端自身不发送任何字节，直接把已收到的字节连同后续连接原样转发给 `fallback`．

> 注意：Sudoku 的编码和填充会带来固定的带宽与 CPU 开销（数据段至少 `1.25x`，加上 `padding-rate`）．它适合需要改变字节分布特征或经由 `httpmask` 转发的场景，不保证在所有网络环境下避免封锁．两端系统时间偏差需在 120 秒以内．

## 生成密钥

使用内置命令分别生成服务端密钥对和每个用户的密钥与凭据：

```sh
# 服务端：把 private-key 填入入站，把 public-key 作为客户端的 server-key
calibox-core keygen sudoku

# 用户：把 private-key 填入客户端，把 credential 填入服务端 users
calibox-core keygen sudoku
```

完整 YAML 参数见 [Sudoku 入站](/docs/config/inbounds/sudoku/)和 [Sudoku 出站](/docs/config/outbounds/sudoku/)．
