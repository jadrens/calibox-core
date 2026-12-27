# calibox-webapi

基于 axum 的 Clash 兼容控制器，提供 HTTP 和 WebSocket 接口。主程序持有运行时状态、绑定地址及监听器，控制器通过 `Arc<dyn Control>` 访问公开状态。该 crate 只依赖通用 Rust 库，已在 Linux 验证。Windows 仍需实机验证。

## 接入工作区

在调用方实现 `calibox_webapi::Control`，将共享状态和已绑定的监听器传给 `serve` 或 `serve_with_ui`（传入 `ui_dir` 时额外在 `/ui`、`/ui/` 与 `/ui/{*path}` 提供静态控制面板 HTML/JS/CSS 服务）。调用方可直接等待服务，也可以在 Tokio 运行时中用 `tokio::spawn` 启动，保留任务句柄以获取错误。

```rust
use std::{path::PathBuf, sync::Arc};
use calibox_webapi::{Control, serve_with_ui};
use tokio::net::TcpListener;

async fn run_controller(
    control: Arc<dyn Control>,
    secret: Option<String>,
    ui_dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:9090").await?;
    serve_with_ui(listener, secret, ui_dir, control).await
}
```

### Control 契约

`Control: Send + Sync`。查询方法返回自有快照，测速、DNS 调试和运维方法异步执行。

| 必需方法 | 返回值与语义 |
| --- | --- |
| `fn configs(&self) -> Value` | 公开配置对象，键使用 kebab-case，如 `{"mode":"rule","mixed-port":7890}` |
| `fn proxies(&self) -> Value` | 内层映射，如 `{"节点组":{"name":"节点组","type":"Selector","all":["DIRECT"],"now":"DIRECT","history":[]}}` |
| `fn rules(&self) -> Value` | 内层有序数组，如 `[{"type":"GeoIP","payload":"CN","proxy":"DIRECT"}]`，支持透传 ProcessName、GeoSite 等规则 |
| `fn connections(&self) -> Value` | `{"connections":[],"downloadTotal":0,"uploadTotal":0}`。连接条目使用 Clash 的 id、metadata、chains、start、upload、download、rule、rulePayload 等字段 |
| `fn traffic(&self) -> Value` | `{"up":0,"down":0}`，单位为字节每秒。多个订阅者共享采样结果，读取时保留计数 |
| `fn select(&self, group: &str, name: &str) -> Result<(), ControlError>` | 原子校验组、成员并切换。组不存在返回 NotFound，成员无效返回 Invalid |
| `fn dialers(&self, name: Option<&str>) -> Result<Value, ControlError>` | 返回全部出站或单个出站的拨号选择快照，仅含名称和成员 |
| `fn set_dialer(&self, name: &str, choice: Option<&str>) -> Result<(), ControlError>` | 设置单个出站的上游，传 None 恢复配置默认值 |
| `fn flush_fakeip(&self) -> Result<(), ControlError>` | 通知运行时清空 Fake-IP 映射 |

以下可选方法有默认实现（默认返回 Unsupported），由根引擎按需覆盖：

- `fn patch_configs(&self, patch: Value) -> Result<(), ControlError>` 接收 JSON 对象。用 `serde_json::from_value` 转成派生 `Deserialize` 且标注 `#[serde(rename_all = "kebab-case")]` 的局部配置类型，校验后整体应用。
- `fn close_connections(&self, id: Option<&str>) -> Result<(), ControlError>` 接收单条连接 ID，`None` 表示全部。
- `fn unselect(&self, group: &str) -> Result<(), ControlError>` 解除自动策略组（url-test / fallback）的手动固定选择（fixed），恢复自动选路。

`Value` 是 `serde_json::Value`，`Result` 是标准库类型。配置及节点快照仅提供面板公开字段。控制器对两者再按字段和类型过滤，包括 tun 和 history 内的字段。规则、连接和流量快照由主程序直接生成公开数据。主程序负责域名保留、Fake-IP 还原、路由匹配和出站选择。本模块不依赖平台进程查询接口。

## 接口

| 请求 | 响应 |
| --- | --- |
| `GET /`、`GET /version` | Clash 问候语、版本对象（使用本 crate 版本，premium 和 meta 均为 false） |
| `GET /configs`、`PATCH /configs` | 读取配置（含 `persist-runtime-config` 与 `persisted-overrides-count`）、原子更新 `mode`、`mode-switch-behavior`、`log-level`、`find-process`、`sniffing`、`unified-delay`、`persist-runtime-config`、`stats.*`、`tun.*` 和 `dns.*` 的任意非空组合。`dns.ns`、`dns.base-ns`、`dns.proxy-ns` 和 `dns.update-ns` 只显示地址，URL 省略路径、查询参数和片段 |
| `GET /configs/overrides`、`DELETE /configs/overrides`、`DELETE /configs/overrides/{key}` | 查看 `data-dir/config.db` 中已持久化的运行时覆盖项（含 `key`、`category`、`value`、`base_value`、`updated_at`）、一键清空全部覆盖项或按点分键名（如 `mode`、`tun.mtu`、`dns.ipv6`）删除单项并热恢复到启动配置基线 |
| `GET /proxies`、`GET /proxies/{name}` | `{"proxies":{...}}`、单个节点或组对象 |
| `GET /group` | `{"proxies":[...]}`，只列可见策略组 |
| `GET /dialers`、`GET /dialers/{name}` | `{"dialers":{"出站名":{...}}}` 或单个出站的拨号选择对象 |
| `PUT /dialers/{name}`、`DELETE /dialers/{name}` | 发送 `{"name":"组名或授权成员"}` 覆盖上游，DELETE 恢复默认值 |
| `PUT /proxies/{name}`、`DELETE /proxies/{name}` | 用 `{"name":"DIRECT"}` 选择成员（对 `Selector` 持久化，对 `URLTest`/`Fallback` 固定成员，对 `LoadBalance` 返回 400）；`DELETE` 解除 `URLTest`/`Fallback` 的手动固定。组不存在返回 404，成员无效返回 400。路径段按 UTF-8 百分号编码，斜杠编码为 `%2F` |
| `GET /users` | 全局用户公开统计、额度、活动会话数 |
| `GET /proxies/{name}/delay`、`GET /group/{name}/delay` | 单节点和非自动组的 `url` 必填；自动策略组（`URLTest`/`Fallback`/`LoadBalance`）调 `/group/{name}/delay` 时可省略 `url` 以复用组配置的 `url`、`timeout` 与 `expected-status`（并对 `URLTest`/`Fallback` 解除 `fixed`）。`timeout` 默认 5000 ms，范围 1–60000，`expected` 可指定状态码或区间。保留最近十次 history，失败记 0；测组时同步写入解析后的叶节点 |
| `GET /logs`、`GET /memory` | HTTP 流或 WebSocket。日志支持 `level` 过滤（省略时默认取当前运行态 `log-level`），内存提供 `inuse` 和 `oslimit` |
| `GET /dns/query?name=localhost&type=A`、`POST /cache/dns/flush` | 查询内置解析器、清普通解析和引导缓存，保留 Fake-IP 租约 |
| `PUT /configs`、`POST /restart` | 加载配置、进程内重启（响应附带 `Connection: close`） |
| `POST /upgrade`、`POST /upgrade/geo`、`POST /upgrade/ui` | 从当前配置的更新源下载并校验（`core` 与 `ui` 的源在启动时固定），缺少对应更新源时返回 501（响应附带 `Connection: close`） |
| `GET /rules` | `{"rules":[...]}` |
| `GET /connections` | HTTP 返回一次快照，WebSocket 持续推送。`metadata.host` 为出站目标，`metadata.sniffHost` 为嗅探域名，未命中时为空字符串 |
| `DELETE /connections`、`DELETE /connections/{id}` | 关闭全部或单条连接 |
| `GET /traffic` | HTTP 持续输出每行一个 JSON 对象，WebSocket 每条文本消息一个对象 |
| `POST /cache/fakeip/flush` | 清空 Fake-IP 缓存 |

流接口可用 `interval` 指定毫秒数，范围 100 到 60000，默认 1000。首帧立即发送。更新成功返回 204。控制操作失败时返回 `{"message":"..."}`，Invalid、NotFound、Unsupported、Internal 分别映射到 400、404、501、500。

### 拨号选择

路径中的 `name` 是出站名。以下为 `GET /dialers/edge` 选择成员 b 后的响应。

```json
{
  "name": "edge",
  "default": "pool",
  "override": "b",
  "selected": "b",
  "now": "b",
  "groups": [{"name": "pool", "all": ["a", "b"], "now": "a"}]
}
```

`default` 为配置默认值，缺省为 `DIRECT`。`override` 未设置时为 null。`selected` 为覆盖或默认名称，`now` 为解组后的实际上一跳。`groups` 按出站授权列出候选组，每组的 `all`、`now` 分别为成员列表和组当前成员。直接选成员只改变目标出站。选择组名时跟随该组。隐藏组默认选择第一项。

读写均沿用 REST 鉴权。成功切换或恢复返回 204，未知出站返回 404，未授权选择、环路或无法构造的链路返回 400，原选择继续生效。候选列表表达配置授权，实际切换时会根据最新链路再次校验。逐出站覆盖与策略组选择默认持久化到 `data-dir/select.db`，启动或重载时若已不满足授权或会产生环路则忽略并回退配置默认值。

### 鉴权

- 设置非空密钥时，HTTP 请求使用 `Authorization: Bearer <token>`。WebSocket 握手也支持 URL 编码的 `?token=`，同时提供时优先校验请求头。CORS 预检由中间件处理。反向代理应省略查询串日志。
- `None` 或空串关闭密钥校验。此时带 `Origin` 的请求仅接受 `localhost`、`127.0.0.1` 和 `[::1]` 来源（允许回环跨端口的 `Sec-Fetch-Site: cross-site`）。无 `Origin` 的请求仅在省略 `Sec-Fetch-Site` 或其值为 `same-origin`、`none` 时放行，建议使用回环监听地址。
- 本服务使用 HTTP/WS，启用 HTTPS/WSS 时由前置代理终止 TLS 并传递 Upgrade 头。

## 调试与范围

在工作区根目录运行以下检查。测试以临时回环端口启动真实服务，使用模拟运行时覆盖 HTTP、WebSocket、字段过滤及公开 API 签名。

```sh
cargo build -p calibox-webapi
cargo fmt -p calibox-webapi --check
cargo clippy -p calibox-webapi --all-targets -- -D warnings
cargo test -p calibox-webapi
```

用已设置的环境变量检查控制器。流量调试命令会持续运行，按 Ctrl+C 结束。

```sh
curl -fsS -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:9090/version
curl -N -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:9090/traffic
```

401 时检查 Bearer 或 WebSocket 查询参数编码，403 时检查浏览器 Origin 和密钥配置。若面板收到 501，检查主程序是否覆盖了对应的可选方法。完整配置语义见[控制器](../../docs/configuration.md#控制器)。
