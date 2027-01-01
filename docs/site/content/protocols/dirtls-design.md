---
title: DirTLS 的设计与伪装思路
sidebar_position: 1.6
section: wrapper
description: 为什么要做 DirTLS，怎样省掉一次往返，以及怎样把真实信息藏进 ECH．
---

# DirTLS 的设计与伪装思路

本文是作者的设计笔记，讲为什么要做 DirTLS，以及伪装时的取舍．配置方法和报文格式见 [REALITY / Vision / DirTLS](/docs/protocols/dirtls/)．

## 起因：TLS in TLS

用 TLS 类的代理访问 HTTPS 网站时，外层先建立一条 TLS 连接，里面再进行一次 TLS 握手．握手由几个连续的短包组成，于是外层连接刚建立，就出现一串有规律的短 TLS 记录．普通的 HTTPS 请求很少这样，服务端通常会一次返回几个大的记录．这就是 TLS in TLS 特征．

AnyTLS 和 REALITY 的 Vision 都靠填充来解决：把这些短记录补长，让它们看起来像正常的 HTTPS．但填充会带来新的问题：每条连接开头都要发送这些大包，却很少出现所伪装的网站应有的小请求．

我做过一个简单的试验：把 3 条 AnyTLS 流量混入 20 条正常的 HTTPS 流量，再把 3 条 REALITY + Vision 流量同样混入正常流量，然后让 Gemini Hydrogen 查看抓包．结果这些代理流量全部被认了出来．

要减轻这种特征，只能更细致地控制流量．AnyTLS 的流量控制很强，REALITY 则比较固定．我最后选择了 REALITY，因为它的维护似乎更积极，Vision 还支持直接转发内层数据．为此我给 Vision 加了可以调节的填充参数 [`vision-seed`](/docs/config/inbounds/vless/#transport-config-ext-vision-seed)，合理调整之后才有所改善．

## 真正的动机：延迟

不过，真正让我想做 DirTLS 的是延迟．

REALITY 必须先完成外层的 TLS 握手，才能传输内层数据．每访问一个新网站，都要在客户端和代理服务器之间多等一次往返．能不能早一点把应用的 `ClientHello` 发出去？DirTLS 就是这样来的．

## 做法：替换 ClientHello

为了方便说明，用四个字母代表各方：

| 代号 | 含义 |
| --- | --- |
| A | 本机的应用程序 |
| C | 代理客户端 |
| P | 代理服务器 |
| S | 要访问的网站 |

1. A 发出访问 S 的 `ClientHello`，被 C 截住．
2. C 把其中的域名换成伪装域名，并把真正的目标加密后放进 ECH 数据，再发给 P．
3. P 解出目标，还原 A 原来的 `ClientHello`，发给 S．
4. 之后 P 只需原样转发，A 和 S 直接完成 TLS 握手．

防火墙看到的是有人在访问 P 上的伪装网站，而后面传输的内容与直接访问 S 时完全相同．整个过程只有一层 TLS，因此没有 TLS in TLS，也就不需要填充．外层握手也不存在了，自然省掉一次往返．

## 为什么只支持 TLS 1.3

TLS 1.2 用明文发送服务器证书，直接转发就会暴露 S 是谁．TLS 1.3 的证书是加密的，没有这个问题．

目标使用 TLS 1.2 时，DirTLS 会在同一条连接上[原地升级](/docs/protocols/dirtls/#san-tiao-wo-shou-lu-jing)为 REALITY + Vision，不用重新连接，也就省掉了重连的往返．

TLS 1.3 已占 TLS 流量的九成以上（可以在 [Cloudflare Radar](https://radar.cloudflare.com/adoption-and-usage) 查看，QUIC 另计），TLS 1.2 正在逐渐被淘汰．所以只直接支持 TLS 1.3，也能覆盖大部分流量．

## 把 ECH 伪装成 GREASE

ECH 是 TLS 的扩展，用来加密 `ClientHello` 中的域名．为了避免它因为少见而被整批拦截，设计者规定了 GREASE：即使网站不支持 ECH，客户端也可以发送一段随机数据充当 ECH．Chrome 等主流浏览器默认会这样做，因此正常流量中本来就有大量带 ECH 的请求．DirTLS 的隐藏数据就伪装成 GREASE．

剩下的问题是长度．有些实现的 ECH 长度随内层 `ClientHello` 变化，而 DirTLS 要藏的内容长度几乎不变，照搬这种做法，长度会集中在少数几个值上，反而成为特征．Chrome 使用的 BoringSSL 则从 `144`、`176`、`208` 和 `240` 字节中随机选择，相邻两种相差 `32` 字节，所以我选择模仿它：

- **A 没有发送 ECH**：从四种长度中随机选择一种．
- **A 发送了 ECH**：加入 `32` 字节的隐藏数据，长度正好变成下一种．
- **A 的 ECH 已经是最大的 `240` 字节**：再加就会超出 Chrome 的范围，所以改用 REALITY，并发送 `144` 字节的 ECH．

后两种情况合起来，相当于把四种长度依次轮换了一位．原来各占四分之一，轮换后仍然各占四分之一：

![ECH 载荷长度的变化](/diagrams/dirtls-grease.svg)

代价是来自 Chrome 的连接约有四分之一要改用 REALITY，多一次往返．[`ech-overflow: side-channel`](/docs/protocols/dirtls/#zhuan-yong-lian-jie-side-channel) 可以省掉它，做法是把放不下的部分改用另一条连接发送．完整规则见[补包策略](/docs/protocols/dirtls/#bu-bao-ce-lve-mo-ni-chrome-de-grease)．

## 其他防护

对于中间人攻击、主动探测和重放，DirTLS 也有相应的设计：隐藏数据与整个 `ClientHello` 绑定，改动任何一位都无法通过验证；用过的数据不能再用；没有通过验证的连接会转到真实的伪装网站．细节见 [REALITY / Vision / DirTLS](/docs/protocols/dirtls/#dirtls)．
