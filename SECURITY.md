# 安全策略 / Security Policy

## 中文

**请不要在公开的 Issue、Discussion 或 pull request 中报告安全漏洞**，也不要在其中贴出能触发崩溃的报文或 PoC。calibox-core 直接处理来自公网的数据，并且常以 root 或较高权限运行，公开的 PoC 会让所有用户立即面临风险。

### 如何报告

请使用 GitHub 的私下报告功能：**[报告漏洞](https://github.com/jadrens/calibox-core/security/advisories/new)**。只有维护者和你能看到报告内容。

请尽量写明：

- 受影响的提交（`git rev-parse HEAD`）、编译选项、操作系统和内核版本
- 触发漏洞所需的配置，以及攻击者需要具备的条件，例如能否在认证前触发
- 复现步骤或 PoC，以及崩溃时的日志或调用栈
- 你认为的影响

提交前，请删去配置和日志中的密码、UUID、私钥、令牌和真实的服务器地址。

### 哪些属于安全漏洞

- 恶意报文或连接使程序崩溃、死循环、耗尽内存，或执行任意代码
- 绕过入站协议、控制接口或面板的认证
- 通过 eBPF 程序、内核模块、TUN 或以 root 运行的部分提升权限，或破坏内核
- 加密、证书验证或防重放失效，密钥或用户数据泄露
- 流量或 DNS 查询违反配置，绕过代理直接发出
- 恶意的订阅、规则集或 Geo 数据读写预期之外的文件，或执行代码

不确定时，请按安全漏洞私下报告。普通的错误、性能问题和功能建议，请提交[公开 Issue](https://github.com/jadrens/calibox-core/issues)。

### 支持的版本

目前只为 `main` 分支的最新代码提供安全修复。报告前，请先确认最新代码仍有该问题。

### 处理过程

维护者会在报告中回复，并与你一起确认影响、准备修复。请在修复发布前，或报告满 90 天之前，不要公开细节。修复后会发布安全公告，并在你同意时注明你的贡献。本项目没有漏洞奖金。

只在你自己的设备和服务器上测试，或事先取得所有者的许可。

## English

**Please do not report security vulnerabilities in public issues, discussions or pull requests**, and do not post packets or proofs of concept there. calibox-core handles data straight from the internet and often runs as root or with elevated privileges, so a public proof of concept puts every user at risk at once.

### How to report

Use GitHub's private reporting: **[Report a vulnerability](https://github.com/jadrens/calibox-core/security/advisories/new)**. Only the maintainer and you can see the report.

Please include, as far as you can:

- the affected commit (`git rev-parse HEAD`), build options, operating system and kernel version
- the configuration needed, and what an attacker needs, for example whether it works before authentication
- steps to reproduce or a proof of concept, with the log or stack trace of a crash
- the impact you expect

Remove passwords, UUIDs, private keys, tokens and real server addresses from configurations and logs first.

### What counts as a vulnerability

- Malicious packets or connections that crash the program, make it loop forever, exhaust its memory or run arbitrary code
- Bypassing the authentication of an inbound protocol, the control API or the dashboard
- Gaining privileges or corrupting the kernel through the eBPF programs, the kernel module, the TUN or anything that runs as root
- Broken encryption, certificate verification or replay protection, and leaks of keys or user data
- Traffic or DNS queries that leave without the proxy, against the configuration
- Malicious subscriptions, rule sets or Geo data that read or write unexpected files or run code

If in doubt, report it privately. For ordinary bugs, performance problems and feature requests, open a [public issue](https://github.com/jadrens/calibox-core/issues).

### Supported versions

Only the latest code on `main` receives security fixes. Please check that the problem still exists there.

### What happens next

The maintainer answers in the report and works with you to confirm the impact and prepare a fix. Please do not publish details before the fix is released or 90 days have passed since your report. A security advisory follows the fix, and names you if you agree. There is no bug bounty.

Only test on your own devices and servers, or with the permission of their owner.
