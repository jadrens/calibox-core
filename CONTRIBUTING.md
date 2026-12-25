# 参与贡献 / Contributing

## 中文

发现安全漏洞时，请按[安全策略](SECURITY.md)私下报告，不要提交公开 Issue。

1. 从 `main` 新建分支，一个 pull request 只做一件事。
2. 提交 Rust 代码前运行 `cargo fmt --all`，CI 会拒绝未格式化的代码。
3. 行为或配置有变化时，同步修改 `docs/site/` 中的中英文文档。
4. 使用了他人的代码时，在 pull request 中写明来源和许可证。
5. 必须接受[贡献者许可协议](CLA.zh.md)，否则不会合并。打开 pull request 后，按机器人的提示回复一句话即可，只需签一次。

版权仍归你所有。除了按本项目的许可证（通常是 GPL）公开，协议还允许 Jadren 按其他条款免费、非商业地分发你的贡献，例如上架应用商店，或与 `crates/tsubasa/` 一起发布。

## English

Report security vulnerabilities privately, as described in the [security policy](SECURITY.md), not in a public issue.

1. Branch from `main`, and keep each pull request to one change.
2. Run `cargo fmt --all` before you commit Rust code. CI rejects unformatted code.
3. If behaviour or configuration changes, update the Chinese and English docs in `docs/site/`.
4. If you use code of others, name its source and licence in the pull request.
5. You must accept the [Contributor License Agreement](CLA.md), otherwise your pull request will not be merged. Open it and reply with the sentence that the bot shows you. You only do this once.

You keep your copyright. Your contribution is published under the licence of the project, normally the GPL. The agreement also lets Jadren distribute it under other terms as long as this is free and non-commercial, for example in app stores or together with `crates/tsubasa/`.
