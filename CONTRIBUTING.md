# 参与贡献 / Contributing

## 中文

发现安全漏洞时，请按[安全策略](SECURITY.md)私下报告，不要提交公开 Issue。

1. 从 `dev` 新建分支，pull request 也提交到 `dev`，一次只做一件事。`main` 只保存最近一次发布的代码和文档，只有修正这个版本的文档时才直接提交到 `main`。
2. 提交 Rust 代码前运行 `cargo fmt --all`，CI 会拒绝未格式化的代码。
3. 行为或配置有变化时，同步修改 `docs/site/` 中的中英文文档。
4. 使用了他人的代码时，在 pull request 中写明来源和许可证。
5. 必须接受[贡献者许可协议](CLA.zh.md)，否则不会合并。打开 pull request 后，按机器人的提示回复一句话即可，只需签一次。

版权仍归你所有。除了按本项目的许可证（通常是 GPL）公开，协议还允许 Jadren 按其他条款免费、非商业地分发你的贡献，例如上架应用商店，或与 `crates/tsubasa/` 一起发布。

### 增量 CI

功能分支按与 `dev` 合并基点的差异选测。Rust 源文件按 Cargo 反向依赖选择测试组，保留格式、编译、Android 和 Windows 检查。未知路径全跑。合入 `dev` 时，只有合并树与来源提交完全一致，且依赖清单、锁文件和 Cargo 配置未变，才逐项复用本仓库来源提交成功的 push CI 中实际通过的任务。其余任务补跑。`main` 和 `dev` 都保存 Rust 缓存。

在 `changes` 日志查看选择和复用结果。手动运行 CI 并留空 `repeat` 可强制全跑。修改测试分组时同步更新 `tools/ci_plan.py` 和 `tools/test_ci_plan.py`。

### 发布缓存

发布标签须指向当前 `main` 提交并匹配 `VERSION`。标签任务只派发，实际构建和发布请查看 `main` 上的 `Release <tag>`。构建和发布前都会核对标签指向。只有 `main` 保存发布依赖缓存，按目标平台和发行版隔离。首次构建或缓存被淘汰后会重新编译。

手动运行 Release 时留空全部输入可试构建，不会发布。若只有安装测试失败，保持 `main` 不变，按 `.github/workflows/release.yml` 顶部示例重试。传入实际构建的运行 ID 和失败的镜像列表，标签派发任务没有安装包。

### 开发

```sh
git config core.hooksPath .githooks   # 克隆后运行一次，提交时先在本地检查
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

| 目录 | 内容 |
| --- | --- |
| `src/` | 引擎、热重载、命令行入口、Android 接口 |
| `crates/` | 各协议、路由、DNS、TUN 等独立模块 |
| `client-dashboard/` | [客户端控制面板](client-dashboard/README.md) |
| `server-panel/` | [服务端面板](server-panel/README.md)，独立的守护程序和网页 |
| `docs/site/` | [文档网站](docs/site/README.md) |
| `tests/interop/` | 互通测试和性能测试脚本 |

本地反复调试优化版时用 `cargo build --profile release-fast --locked`，它关闭 LTO 并启用增量编译，改动后重编快得多，产物在 `target/release-fast/`。发布和跑基准仍用 `--release`。

## English

Report security vulnerabilities privately, as described in the [security policy](SECURITY.md), not in a public issue.

1. Branch from `dev`, open the pull request against `dev`, and keep it to one change. `main` only holds the code and docs of the latest release. Only corrections to the docs of that release go to `main` directly.
2. Run `cargo fmt --all` before you commit Rust code. CI rejects unformatted code.
3. If behaviour or configuration changes, update the Chinese and English docs in `docs/site/`.
4. If you use code of others, name its source and licence in the pull request.
5. You must accept the [Contributor License Agreement](CLA.md), otherwise your pull request will not be merged. Open it and reply with the sentence that the bot shows you. You only do this once.

You keep your copyright. Your contribution is published under the licence of the project, normally the GPL. The agreement also lets Jadren distribute it under other terms as long as this is free and non-commercial, for example in app stores or together with `crates/tsubasa/`.

### Incremental CI

Feature pushes compare against the merge base with `dev`. Rust source changes select test groups by reverse Cargo dependencies and retain formatting, compile, Android and Windows checks. Unknown paths trigger all jobs. On `dev`, a merge with the same tree as its second parent can reuse individual passing jobs from that parent's successful same-repository push CI. Manifest, lockfile or Cargo configuration changes force a full run. All missing jobs run on `dev`. Both `main` and `dev` save Rust caches.

See the `changes` log for selected and reused jobs. Dispatch CI with an empty `repeat` to force a full run. Update `tools/ci_plan.py` and `tools/test_ci_plan.py` when changing test groups.

### Release caches

Tag the current `main` commit with the value of `VERSION`. The tag run only dispatches. Follow `Release <tag>` on `main` for the build and publication. Both stages verify the tag commit. Only `main` saves release dependency caches, separated by target and edition. Cold or evicted caches require recompilation.

Dispatch Release with all inputs blank for a dry run. If only installation tests failed, keep `main` unchanged and follow the retry example in `.github/workflows/release.yml`. Supply the build run ID and failed images. The tag dispatcher has no packages.

### Development

```sh
git config core.hooksPath .githooks   # once after cloning, to check before each commit
cargo test --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

| Directory | Content |
| --- | --- |
| `src/` | Engine, hot reload, command line, Android interface |
| `crates/` | Modules for protocols, routing, DNS, TUN and more |
| `client-dashboard/` | [Client web dashboard](client-dashboard/README.md) |
| `server-panel/` | [Server panel](server-panel/README.md), a daemon of its own with its web pages |
| `docs/site/` | [Documentation site](docs/site/README.md) |
| `tests/interop/` | Interoperability tests and benchmarks |

To rebuild an optimized binary often, use `cargo build --profile release-fast --locked`. It turns LTO off and builds incrementally, so rebuilds are much faster. The output is in `target/release-fast/`. Releases and benchmarks still use `--release`.
