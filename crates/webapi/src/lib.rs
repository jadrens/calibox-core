//! Calibox 的 Clash 兼容控制接口。
//!
//! 调用方提供已绑定的监听器和运行时状态，详见 [Control] 和 [serve]。

pub mod monitor;
mod snapshot;
mod stream;
mod ui;

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Request, State},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tower_http::cors::{Any, CorsLayer};

/// 由主程序实现。方法应只读写内存，返回自有快照，避免阻塞 Tokio 工作线程。
/// `proxies` 和 `rules` 返回内层值，其余快照直接作为响应。
#[async_trait::async_trait]
pub trait Control: Send + Sync {
    /// 可公开的配置对象，排除密钥、认证信息等敏感字段。
    fn configs(&self) -> Value;
    /// 运行时权限降级与结构化告警快照。
    fn warnings(&self) -> Value {
        json!({ "warnings": [] })
    }
    fn users(&self) -> Value {
        json!({})
    }
    /// 按名称索引的节点及策略组公开状态，排除原始出站配置。
    fn proxies(&self) -> Value;
    /// 按匹配顺序排列的规则数组。
    fn rules(&self) -> Value;
    /// 包含 connections、downloadTotal、uploadTotal 等字段的对象。
    fn connections(&self) -> Value;
    /// 包含 up、down 的每秒字节数对象，多订阅者读取时不能清零计数器。
    fn traffic(&self) -> Value;
    /// 多维累计流量统计（按出站、入站、应用/UID、域名聚合活跃与已关闭连接）。
    fn stats(&self, _scope: StatsScope) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }
    /// 清零已关闭连接的历史流量累计（不影响活跃连接当前计数）。
    fn reset_stats(&self) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 按时间段查询流量历史。
    fn stats_history(&self, _query: HistoryQuery) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }
    /// 删除全部流量历史，不影响累计统计。
    fn clear_stats_history(&self) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 原子校验策略组、成员并切换。
    fn select(&self, group: &str, name: &str) -> Result<(), ControlError>;
    /// 解除自动策略组（url-test / fallback）的手动固定选择，恢复自动选路。
    fn unselect(&self, _group: &str) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }
    fn dialers(&self, _name: Option<&str>) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }
    fn set_dialer(&self, _name: &str, _choice: Option<&str>) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }
    fn flush_dns(&self) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }
    async fn dns_query(&self, _name: &str, _kind: &str) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }
    async fn delay(&self, _name: &str, _group: bool, _query: Delay) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }
    async fn manage(&self, _action: &str, _body: Value) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }
    /// 判断给定路径是否指向启动时的配置文件。
    fn is_startup_config_path(&self, _path: &str) -> bool {
        false
    }
    fn flush_fakeip(&self) -> Result<(), ControlError>;

    /// 可选。整体校验并应用 PATCH 对象。
    fn patch_configs(&self, _patch: Value) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 列出运行时持久化开关状态与 `config.db` 中已保存的覆盖项列表。
    fn config_overrides(&self) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 删除单条（`Some(key)`）或清空全部（`None`）持久化覆盖项并热恢复启动配置基线，返回最新覆盖项视图。
    fn delete_config_override(&self, _key: Option<&str>) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 可选。None 表示全部连接。
    fn close_connections(&self, _id: Option<&str>) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 返回本地 MITM Root CA 证书 PEM。
    fn mitm_ca_pem(&self) -> Result<String, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 返回本地 MITM Root CA 元信息。
    fn mitm_ca_info(&self) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 在 cert.db 中重新生成/轮换 MITM Root CA。
    fn mitm_ca_regenerate(&self) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 获取 MITM 域名配置（动态与静态合并视图）。
    fn mitm_hosts(&self) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 整体替换动态 MITM 域名列表并原子热更新。
    fn put_mitm_hosts(&self, _body: Value) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 列出所有动态 MITM 重写规则。
    fn mitm_rules(&self) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 新增一条动态 MITM 重写规则并原子热更新。
    fn create_mitm_rule(&self, _body: Value) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 修改一条动态 MITM 重写规则并原子热更新。
    fn update_mitm_rule(&self, _id: i64, _body: Value) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 删除一条动态 MITM 重写规则并原子热更新。
    fn delete_mitm_rule(&self, _id: i64) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 列出可用的动态路由注入插桩槽位（`default`、YAML `SLOT,<name>`、`bottom`）。
    fn route_slots(&self) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 列出动态路由规则及可用插桩槽位。
    fn route_rules(&self) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 新增一条动态路由规则并原子热更新。
    fn create_route_rule(&self, _body: Value) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 修改一条动态路由规则并原子热更新。
    fn update_route_rule(&self, _id: i64, _body: Value) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 删除一条动态路由规则并原子热更新。
    fn delete_route_rule(&self, _id: i64) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 返回抓包与 MITM 运行状态快照。
    fn capture_status(&self) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 动态开关抓包或 MITM，返回更新后的状态快照。
    fn patch_capture_status(&self, _patch: Value) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 查询抓包请求摘要列表。
    fn capture_requests(&self, _query: CaptureRequestsQuery) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 按 ID 获取单条完整抓包详情。
    fn capture_request_detail(&self, _id: u64) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 按 ID 分页获取单条会话的 Wireshark 风格帧列表。
    fn capture_request_frames(
        &self,
        _id: u64,
        _query: CaptureFramesQuery,
    ) -> Result<Value, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 清空抓包历史。
    fn clear_capture_requests(&self) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 订阅实时抓包事件推送（每条消息为序列化后的 JSON 字符串）。
    fn subscribe_capture(&self) -> Result<tokio::sync::broadcast::Receiver<String>, ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 是否已在配置中开启 `api.manage`（同时要求配置了非空 `api.secret`）。
    fn config_file_manage_enabled(&self) -> bool {
        false
    }

    /// 读取启动配置文件的原文、SHA-256 revision 与可写状态。
    fn get_config_file(&self) -> Result<ConfigFileSnapshot, ConfigFileError> {
        Err(ConfigFileError::Unsupported)
    }

    /// 仅按启动文件规则（含相对路径、版本转换与防自锁检查）校验候选配置文本。
    fn check_config_file(&self, _content: String) -> Result<(), ConfigFileError> {
        Err(ConfigFileError::Unsupported)
    }

    /// 校验并写回启动配置文件（保留 `.bak` 与权限/属主，跟随符号链接），可选热重载并在失败时回滚。
    async fn put_config_file(
        &self,
        _req: PutConfigFileRequest,
    ) -> Result<PutConfigFileResponse, ConfigFileError> {
        Err(ConfigFileError::Unsupported)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ConfigFileSnapshot {
    pub content: String,
    pub revision: String,
    pub writable: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutConfigFileRequest {
    pub content: String,
    pub revision: String,
    pub apply: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PutConfigFileResponse {
    pub revision: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckConfigFileRequest {
    pub content: String,
}

#[derive(Debug, Clone)]
pub enum ConfigFileError {
    Forbidden(&'static str),
    BadRequest(String),
    Conflict(String),
    Internal(String),
    Unsupported,
}

impl IntoResponse for ConfigFileError {
    fn into_response(self) -> Response {
        match self {
            Self::Forbidden(reason) => error(StatusCode::FORBIDDEN, reason),
            Self::BadRequest(reason) => {
                error(StatusCode::BAD_REQUEST, &sanitize_error_message(&reason))
            }
            Self::Conflict(reason) => error(StatusCode::CONFLICT, &sanitize_error_message(&reason)),
            Self::Internal(reason) => error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &sanitize_error_message(&reason),
            ),
            Self::Unsupported => ControlError::Unsupported.into_response(),
        }
    }
}

/// 清理返回给管理者的配置校验/重载错误消息，保留行号、字段名与失败原因，剥离可能夹带的凭据字面量或私有 URL 路径。
pub fn sanitize_error_message(raw: &str) -> String {
    let mut normalized = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped == ' ' {
            if !prev_space && !normalized.is_empty() {
                normalized.push(' ');
                prev_space = true;
            }
        } else {
            normalized.push(mapped);
            prev_space = false;
        }
    }
    while normalized.ends_with(' ') {
        normalized.pop();
    }
    let without_echo = strip_serde_value_echo(&normalized);
    let without_urls = strip_url_secrets(&without_echo);
    monitor::redact_sensitive(&without_urls)
}

fn strip_serde_value_echo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let mut matched = false;
        for (prefix, replacement) in [
            ("invalid type: string \"", "invalid type: string"),
            ("invalid value: string \"", "invalid value: string"),
        ] {
            if let Some(after) = rest.strip_prefix(prefix) {
                out.push_str(replacement);
                let mut chars = after.char_indices();
                let mut end = after.len();
                while let Some((idx, ch)) = chars.next() {
                    if ch == '\\' {
                        let _ = chars.next();
                        continue;
                    }
                    if ch == '"' {
                        end = idx + 1;
                        break;
                    }
                }
                rest = &after[end..];
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        if let Some(after) = rest.strip_prefix("unknown variant `") {
            out.push_str("unknown variant");
            if let Some((_, tail)) = after.split_once('`') {
                rest = tail;
            } else {
                rest = "";
            }
            continue;
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

fn strip_url_secrets(input: &str) -> String {
    const SCHEMES: &[&str] = &[
        "https://", "http://", "quic://", "tls://", "wss://", "ws://", "udp://", "tcp://",
    ];
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if let Some(scheme) = SCHEMES.iter().copied().find(|s| lower[i..].starts_with(s)) {
            let prev_ok = i == 0
                || !input.as_bytes()[i - 1].is_ascii_alphanumeric()
                    && input.as_bytes()[i - 1] != b'+';
            if prev_ok {
                let after_scheme = i + scheme.len();
                let token_end = input[after_scheme..]
                    .find(|c: char| {
                        c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '}' | ',' | ';')
                    })
                    .map_or(input.len(), |off| after_scheme + off);
                let url_body = &input[after_scheme..token_end];
                let authority = url_body.split(['/', '?', '#']).next().unwrap_or("");
                let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
                out.push_str(&input[i..after_scheme]);
                out.push_str(host_port);
                i = token_end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn json_body_error(err: &serde_json::Error) -> ConfigFileError {
    let msg = err.to_string();
    let detail = ["unknown field", "missing field"].iter().find_map(|kind| {
        let rest = msg.strip_prefix(kind)?.strip_prefix(" `")?;
        Some(format!(": {kind} {}", rest.split_once('`')?.0))
    });
    ConfigFileError::BadRequest(format!(
        "invalid JSON request body{}",
        detail.unwrap_or_default()
    ))
}

fn deserialize_optional_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(other) => Err(serde::de::Error::custom(format!("invalid bool: {other}"))),
    }
}

fn deserialize_optional_usize<'de, D>(deserializer: D) -> Result<Option<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => s
            .parse::<usize>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom(format!("invalid usize: {s}"))),
    }
}

fn deserialize_optional_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => s
            .parse::<u64>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom(format!("invalid u64: {s}"))),
    }
}

fn deserialize_optional_u16<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(s) => s
            .parse::<u16>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom(format!("invalid u16: {s}"))),
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CaptureRequestsQuery {
    pub q: Option<String>,
    pub search: Option<String>,
    pub protocol: Option<String>,
    pub network: Option<String>,
    pub process: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    pub connection_id: Option<u64>,
    pub host: Option<String>,
    pub method: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_u16")]
    pub status: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_optional_bool")]
    pub mitm: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_bool")]
    pub rewritten: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    pub before_id: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_optional_usize")]
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CaptureFramesQuery {
    #[serde(default, deserialize_with = "deserialize_optional_usize")]
    pub offset: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_optional_usize")]
    pub limit: Option<usize>,
}

/// 控制操作失败原因。HTTP 层只返回固定消息，避免泄漏运行时错误中的配置。
#[derive(Debug, Clone, Copy)]
pub enum ControlError {
    Invalid,
    InvalidDialer,
    Forbidden(&'static str),
    NotFound,
    Unsupported,
    Timeout,
    Internal,
}

impl IntoResponse for ControlError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Invalid => (StatusCode::BAD_REQUEST, "Bad request"),
            Self::InvalidDialer => (
                StatusCode::BAD_REQUEST,
                "Invalid dialer chain or unsupported transport",
            ),
            Self::Forbidden(reason) => (StatusCode::FORBIDDEN, reason),
            Self::NotFound => (StatusCode::NOT_FOUND, "Not found"),
            Self::Timeout => (StatusCode::GATEWAY_TIMEOUT, "Timeout"),
            Self::Unsupported => (StatusCode::NOT_IMPLEMENTED, "Not implemented"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "Internal error"),
        };
        error(status, message)
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "message": message }))).into_response()
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

#[derive(Clone)]
struct App {
    lifetime: tokio::sync::watch::Receiver<()>,
    control: Arc<dyn Control>,
    secret: Option<Arc<str>>,
}

impl App {
    fn authorize(&self, headers: &HeaderMap, ws_token: Option<&str>) -> Result<(), Response> {
        if self.lifetime.has_changed().is_err() {
            return Err((
                [(header::CONNECTION, "close")],
                ControlError::Invalid.into_response(),
            )
                .into_response());
        }
        let Some(secret) = &self.secret else {
            // 同时约束普通请求和不受 CORS 限制的浏览器 WebSocket。
            if let Some(host) = headers.get(header::HOST) {
                let allowed = host
                    .to_str()
                    .ok()
                    .and_then(|s| s.parse::<axum::http::uri::Authority>().ok())
                    .is_some_and(|auth| is_loopback_host(auth.host()));
                if !allowed {
                    return Err(error(
                        StatusCode::FORBIDDEN,
                        "Remote host requires a secret",
                    ));
                }
            }
            let mut verified_loopback_origin = false;
            if let Some(origin) = headers.get(header::ORIGIN) {
                let allowed = Uri::try_from(origin.as_bytes())
                    .ok()
                    .and_then(|uri| uri.host().map(is_loopback_host))
                    .unwrap_or(false);
                if !allowed {
                    return Err(error(
                        StatusCode::FORBIDDEN,
                        "Remote origin requires a secret",
                    ));
                }
                verified_loopback_origin = true;
            }
            if let Some(site) = headers.get("sec-fetch-site") {
                let allowed = site.to_str().ok().is_some_and(|s| {
                    let s = s.trim();
                    s.eq_ignore_ascii_case("same-origin")
                        || s.eq_ignore_ascii_case("none")
                        || (verified_loopback_origin
                            && (s.eq_ignore_ascii_case("same-site")
                                || s.eq_ignore_ascii_case("cross-site")))
                });
                if !allowed {
                    return Err(error(
                        StatusCode::FORBIDDEN,
                        "Cross-site request requires a secret",
                    ));
                }
            }
            return Ok(());
        };

        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
            .map(|(_, token)| token)
            .or(ws_token);
        if token.is_some_and(|token| bool::from(secret.as_bytes().ct_eq(token.as_bytes()))) {
            return Ok(());
        }
        Err((
            [(header::WWW_AUTHENTICATE, "Bearer")],
            error(StatusCode::UNAUTHORIZED, "Unauthorized"),
        )
            .into_response())
    }

    pub(crate) fn require_secret(&self, reason: &'static str) -> Result<(), ControlError> {
        if self.secret.is_some() {
            Ok(())
        } else {
            Err(ControlError::Forbidden(reason))
        }
    }

    fn require_config_manage(&self) -> Result<(), ConfigFileError> {
        if self.secret.is_none() || !self.control.config_file_manage_enabled() {
            return Err(ConfigFileError::Forbidden(
                "Configuration file management requires api.secret and api.manage: true",
            ));
        }
        Ok(())
    }
}

async fn authorize_rest(State(app): State<App>, request: Request, next: Next) -> Response {
    if let Err(response) = app.authorize(request.headers(), None) {
        return response;
    }
    next.run(request).await
}

async fn proxy(
    State(app): State<App>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ControlError> {
    let mut proxies = snapshot::proxies(app.control.proxies())?;
    proxies
        .as_object_mut()
        .ok_or(ControlError::Internal)?
        .remove(&name)
        .map(Json)
        .ok_or(ControlError::NotFound)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Selection {
    name: String,
}

async fn select(
    State(app): State<App>,
    Path(group): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ControlError> {
    let selection: Selection = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if selection.name.is_empty() {
        return Err(ControlError::Invalid);
    }
    tokio::task::spawn_blocking(move || app.control.select(&group, &selection.name))
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok(StatusCode::NO_CONTENT)
}

async fn unselect(
    State(app): State<App>,
    Path(group): Path<String>,
) -> Result<StatusCode, ControlError> {
    tokio::task::spawn_blocking(move || app.control.unselect(&group))
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok(StatusCode::NO_CONTENT)
}

async fn dialers(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    app.control.dialers(None).map(Json)
}

async fn dialer(
    State(app): State<App>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ControlError> {
    app.control.dialers(Some(&name)).map(Json)
}

async fn set_dialer(
    State(app): State<App>,
    Path(name): Path<String>,
    method: Method,
    body: Bytes,
) -> Result<StatusCode, ControlError> {
    let choice = if method == Method::PUT {
        let selection: Selection =
            serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
        Some(selection.name)
    } else {
        None
    };
    tokio::task::spawn_blocking(move || app.control.set_dialer(&name, choice.as_deref()))
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok(StatusCode::NO_CONTENT)
}

async fn patch_configs(State(app): State<App>, body: Bytes) -> Result<StatusCode, ControlError> {
    app.require_secret("Modifying runtime configuration requires api.secret")?;
    let patch: Value = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if !patch.is_object() {
        return Err(ControlError::Invalid);
    }
    tokio::task::spawn_blocking(move || app.control.patch_configs(patch))
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok(StatusCode::NO_CONTENT)
}

async fn close_all(State(app): State<App>) -> Result<StatusCode, ControlError> {
    app.control.close_connections(None)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn close_one(
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<StatusCode, ControlError> {
    app.control.close_connections(Some(&id))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Delay {
    #[serde(default)]
    pub url: String,
    pub timeout: Option<u64>,
    pub expected: Option<String>,
    #[serde(default)]
    pub unified: Option<bool>,
}
async fn delay(
    State(app): State<App>,
    Path(name): Path<String>,
    uri: Uri,
    axum::extract::Query(query): axum::extract::Query<Delay>,
) -> Result<Json<Value>, ControlError> {
    app.control
        .delay(&name, uri.path().starts_with("/group/"), query)
        .await
        .map(Json)
}
#[derive(Deserialize)]
struct DnsQuery {
    name: String,
    #[serde(default, rename = "type")]
    kind: String,
}
async fn dns_query(
    State(app): State<App>,
    axum::extract::Query(query): axum::extract::Query<DnsQuery>,
) -> Result<Json<Value>, ControlError> {
    app.control
        .dns_query(&query.name, &query.kind)
        .await
        .map(Json)
}
async fn flush_dns(State(app): State<App>) -> Result<StatusCode, ControlError> {
    app.control.flush_dns()?;
    Ok(StatusCode::NO_CONTENT)
}
async fn manage(State(app): State<App>, uri: Uri, body: Bytes) -> Result<Response, ControlError> {
    match uri.path() {
        "/restart" => {
            app.require_secret("Restarting the core process requires api.secret")?;
        }
        "/upgrade" | "/upgrade/geo" | "/upgrade/ui" => {
            app.require_secret("Upgrading core, geo databases, or UI files requires api.secret")?;
        }
        _ => {}
    }
    let body = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?
    };
    let obj = body.as_object().ok_or(ControlError::Invalid)?;
    if uri.path() == "/configs" && app.secret.is_none() {
        if obj
            .get("payload")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
        {
            return Err(ControlError::Forbidden(
                "Loading inline configuration payload requires api.secret",
            ));
        }
        if let Some(path_val) = obj.get("path")
            && !path_val.is_null()
            && path_val.as_str() != Some("")
        {
            let path_str = path_val.as_str().ok_or(ControlError::Invalid)?;
            if !app.control.is_startup_config_path(path_str) {
                return Err(ControlError::Forbidden(
                    "Loading another configuration path requires api.secret",
                ));
            }
        }
    }
    app.control.manage(uri.path(), body).await?;
    Ok(([(header::CONNECTION, "close")], StatusCode::NO_CONTENT).into_response())
}
async fn flush_fakeip(State(app): State<App>) -> Result<StatusCode, ControlError> {
    tokio::task::spawn_blocking(move || app.control.flush_fakeip())
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok(StatusCode::NO_CONTENT)
}

async fn version() -> Json<Value> {
    Json(json!({
        "version": concat!("calibox-core ", env!("CARGO_PKG_VERSION")),
        "premium": false,
        "meta": true,
    }))
}

async fn private_network_cors(req: Request, next: Next) -> Response {
    let pna_preflight = req
        .headers()
        .contains_key("access-control-request-private-network");
    let mut resp = next.run(req).await;
    if pna_preflight
        || resp
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    {
        resp.headers_mut().insert(
            header::HeaderName::from_static("access-control-allow-private-network"),
            header::HeaderValue::from_static("true"),
        );
    }
    resp
}

async fn configs(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    snapshot::configs(app.control.configs()).map(Json)
}

async fn get_config_file(State(app): State<App>) -> Result<Response, ConfigFileError> {
    app.require_config_manage()?;
    let snap = tokio::task::spawn_blocking(move || app.control.get_config_file())
        .await
        .map_err(|_| ConfigFileError::Internal("configuration file task panicked".into()))??;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(snap)).into_response())
}

async fn check_config_file(
    State(app): State<App>,
    body: Bytes,
) -> Result<StatusCode, ConfigFileError> {
    app.require_config_manage()?;
    let req: CheckConfigFileRequest =
        serde_json::from_slice(&body).map_err(|e| json_body_error(&e))?;
    tokio::task::spawn_blocking(move || app.control.check_config_file(req.content))
        .await
        .map_err(|_| ConfigFileError::Internal("configuration check task panicked".into()))??;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_config_file(State(app): State<App>, body: Bytes) -> Result<Response, ConfigFileError> {
    app.require_config_manage()?;
    let req: PutConfigFileRequest =
        serde_json::from_slice(&body).map_err(|e| json_body_error(&e))?;
    let apply = req.apply;
    let resp = app.control.put_config_file(req).await?;
    if apply {
        Ok((
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::CONNECTION, "close"),
            ],
            Json(resp),
        )
            .into_response())
    } else {
        Ok(([(header::CACHE_CONTROL, "no-store")], Json(resp)).into_response())
    }
}

async fn warnings(State(app): State<App>) -> Json<Value> {
    Json(app.control.warnings())
}

async fn config_overrides(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    let raw = tokio::task::spawn_blocking(move || app.control.config_overrides())
        .await
        .map_err(|_| ControlError::Internal)??;
    snapshot::config_overrides(raw).map(Json)
}

async fn clear_config_overrides(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    app.require_secret("Modifying configuration overrides requires api.secret")?;
    let raw = tokio::task::spawn_blocking(move || app.control.delete_config_override(None))
        .await
        .map_err(|_| ControlError::Internal)??;
    snapshot::config_overrides(raw).map(Json)
}

async fn delete_one_config_override(
    State(app): State<App>,
    Path(key): Path<String>,
) -> Result<Json<Value>, ControlError> {
    app.require_secret("Modifying configuration overrides requires api.secret")?;
    let key = key.trim().to_owned();
    if key.is_empty() {
        return Err(ControlError::Invalid);
    }
    let raw = tokio::task::spawn_blocking(move || app.control.delete_config_override(Some(&key)))
        .await
        .map_err(|_| ControlError::Internal)??;
    snapshot::config_overrides(raw).map(Json)
}

async fn proxies(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    let proxies = snapshot::proxies(app.control.proxies())?;
    Ok(Json(json!({"proxies": proxies})))
}

async fn groups(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    let proxies = snapshot::proxies(app.control.proxies())?;
    let groups: Vec<_> = proxies
        .as_object()
        .ok_or(ControlError::Internal)?
        .values()
        .filter(|node| node["all"].is_array())
        .collect();
    Ok(Json(json!({"proxies":groups})))
}

async fn rules(State(app): State<App>) -> Json<Value> {
    Json(json!({"rules": app.control.rules()}))
}

async fn mitm_ca_crt(State(app): State<App>) -> Result<Response, ControlError> {
    app.require_secret("Exporting or generating MITM CA certificate requires api.secret")?;
    let pem = tokio::task::spawn_blocking(move || app.control.mitm_ca_pem())
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-x509-ca-cert"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"calibox-mitm-ca.crt\"",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        pem,
    )
        .into_response())
}

async fn capture_status(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    app.control.capture_status().map(Json)
}

async fn patch_capture_status(
    State(app): State<App>,
    body: Bytes,
) -> Result<Json<Value>, ControlError> {
    app.require_secret("Modifying capture or MITM status requires api.secret")?;
    let patch: Value = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if !patch.is_object() {
        return Err(ControlError::Invalid);
    }
    tokio::task::spawn_blocking(move || app.control.patch_capture_status(patch))
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn capture_requests(
    State(app): State<App>,
    query: Result<
        axum::extract::Query<CaptureRequestsQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Result<Json<Value>, ControlError> {
    app.require_secret("Reading captured traffic requires api.secret")?;
    let axum::extract::Query(query) = query.map_err(|_| ControlError::Invalid)?;
    app.control.capture_requests(query).map(Json)
}

async fn capture_request_detail(
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ControlError> {
    app.require_secret("Reading captured traffic requires api.secret")?;
    let id: u64 = id.parse().map_err(|_| ControlError::Invalid)?;
    tokio::task::spawn_blocking(move || app.control.capture_request_detail(id))
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn mitm_ca_info(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    tokio::task::spawn_blocking(move || app.control.mitm_ca_info())
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn mitm_ca_regenerate(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    app.require_secret("Regenerating MITM CA certificate requires api.secret")?;
    tokio::task::spawn_blocking(move || app.control.mitm_ca_regenerate())
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn mitm_hosts(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    tokio::task::spawn_blocking(move || app.control.mitm_hosts())
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn put_mitm_hosts(State(app): State<App>, body: Bytes) -> Result<Json<Value>, ControlError> {
    app.require_secret("Modifying MITM hosts requires api.secret")?;
    let payload: Value = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if !payload.is_object() {
        return Err(ControlError::Invalid);
    }
    tokio::task::spawn_blocking(move || app.control.put_mitm_hosts(payload))
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn mitm_rules(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    tokio::task::spawn_blocking(move || app.control.mitm_rules())
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn create_mitm_rule(
    State(app): State<App>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ControlError> {
    app.require_secret("Modifying MITM rules requires api.secret")?;
    let payload: Value = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if !payload.is_object() {
        return Err(ControlError::Invalid);
    }
    let created = tokio::task::spawn_blocking(move || app.control.create_mitm_rule(payload))
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn update_mitm_rule(
    State(app): State<App>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ControlError> {
    app.require_secret("Modifying MITM rules requires api.secret")?;
    let id: i64 = id.parse().map_err(|_| ControlError::Invalid)?;
    let payload: Value = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if !payload.is_object() {
        return Err(ControlError::Invalid);
    }
    tokio::task::spawn_blocking(move || app.control.update_mitm_rule(id, payload))
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn delete_mitm_rule(
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<StatusCode, ControlError> {
    app.require_secret("Modifying MITM rules requires api.secret")?;
    let id: i64 = id.parse().map_err(|_| ControlError::Invalid)?;
    tokio::task::spawn_blocking(move || app.control.delete_mitm_rule(id))
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok(StatusCode::NO_CONTENT)
}

async fn route_slots(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    app.control.route_slots().map(Json)
}

async fn route_rules(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    tokio::task::spawn_blocking(move || app.control.route_rules())
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn create_route_rule(
    State(app): State<App>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), ControlError> {
    app.require_secret("Modifying dynamic route rules requires api.secret")?;
    let payload: Value = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if !payload.is_object() {
        return Err(ControlError::Invalid);
    }
    let created = tokio::task::spawn_blocking(move || app.control.create_route_rule(payload))
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn update_route_rule(
    State(app): State<App>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, ControlError> {
    app.require_secret("Modifying dynamic route rules requires api.secret")?;
    let id: i64 = id.parse().map_err(|_| ControlError::Invalid)?;
    let payload: Value = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if !payload.is_object() {
        return Err(ControlError::Invalid);
    }
    tokio::task::spawn_blocking(move || app.control.update_route_rule(id, payload))
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn delete_route_rule(
    State(app): State<App>,
    Path(id): Path<String>,
) -> Result<StatusCode, ControlError> {
    app.require_secret("Modifying dynamic route rules requires api.secret")?;
    let id: i64 = id.parse().map_err(|_| ControlError::Invalid)?;
    tokio::task::spawn_blocking(move || app.control.delete_route_rule(id))
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok(StatusCode::NO_CONTENT)
}

async fn capture_request_frames(
    State(app): State<App>,
    Path(id): Path<String>,
    query: Result<
        axum::extract::Query<CaptureFramesQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Result<Json<Value>, ControlError> {
    app.require_secret("Reading captured traffic requires api.secret")?;
    let id: u64 = id.parse().map_err(|_| ControlError::Invalid)?;
    let axum::extract::Query(query) = query.map_err(|_| ControlError::Invalid)?;
    tokio::task::spawn_blocking(move || app.control.capture_request_frames(id, query))
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn clear_capture_requests(State(app): State<App>) -> Result<StatusCode, ControlError> {
    app.require_secret("Clearing captured traffic requires api.secret")?;
    app.control.clear_capture_requests()?;
    Ok(StatusCode::NO_CONTENT)
}

async fn traffic_stats(
    State(app): State<App>,
    query: Result<axum::extract::Query<StatsQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Value>, ControlError> {
    let axum::extract::Query(query) = query.map_err(|_| ControlError::Invalid)?;
    app.control.stats(query.scope).map(Json)
}

async fn reset_traffic_stats(State(app): State<App>) -> Result<StatusCode, ControlError> {
    app.require_secret("Clearing traffic statistics requires api.secret")?;
    app.control.reset_stats()?;
    Ok(StatusCode::NO_CONTENT)
}

/// 统计范围：全部（含 `stat.db` 中保存的部分），或仅本次启动以来。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatsScope {
    #[default]
    All,
    Runtime,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StatsQuery {
    scope: StatsScope,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryQuery {
    pub scope: StatsScope,
    pub from: Option<String>,
    pub to: Option<String>,
    pub step: Option<String>,
    pub by: Option<String>,
    pub key: Option<String>,
    pub limit: Option<usize>,
}

async fn stats_history(
    State(app): State<App>,
    query: Result<axum::extract::Query<HistoryQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Json<Value>, ControlError> {
    let axum::extract::Query(query) = query.map_err(|_| ControlError::Invalid)?;
    tokio::task::spawn_blocking(move || app.control.stats_history(query))
        .await
        .map_err(|_| ControlError::Internal)?
        .map(Json)
}

async fn clear_stats_history(State(app): State<App>) -> Result<StatusCode, ControlError> {
    app.require_secret("Clearing traffic statistics requires api.secret")?;
    tokio::task::spawn_blocking(move || app.control.clear_stats_history())
        .await
        .map_err(|_| ControlError::Internal)??;
    Ok(StatusCode::NO_CONTENT)
}

/// 用现有监听器启动 HTTP 服务。None 或空串表示无密钥，仅供受信任的本机客户端。
pub async fn serve(
    listener: TcpListener,
    secret: Option<String>,
    control: Arc<dyn Control>,
) -> anyhow::Result<()> {
    serve_with_ui(listener, secret, None, control).await
}

/// 启动 HTTP 服务并在配置了 `ui_dir` 时在 `/ui/` 挂载静态控制面板前端。
pub async fn serve_with_ui(
    listener: TcpListener,
    secret: Option<String>,
    ui_dir: Option<std::path::PathBuf>,
    control: Arc<dyn Control>,
) -> anyhow::Result<()> {
    let (_life, mut shutdown_rx) = tokio::sync::watch::channel(());
    let lifetime = shutdown_rx.clone();
    let app = App {
        lifetime,
        control,
        secret: secret.filter(|s| !s.is_empty()).map(Arc::from),
    };
    let routes = Router::new()
        .route("/", get(|| async { Json(json!({"hello": "clash"})) }))
        .route("/version", get(version))
        .route("/warnings", get(warnings))
        .route("/configs", get(configs).patch(patch_configs).put(manage))
        .route("/config/file", get(get_config_file).put(put_config_file))
        .route("/config/file/check", post(check_config_file))
        .route(
            "/configs/overrides",
            get(config_overrides).delete(clear_config_overrides),
        )
        .route(
            "/configs/overrides/{key}",
            delete(delete_one_config_override),
        )
        .route("/dialers", get(dialers))
        .route(
            "/dialers/{name}",
            get(dialer).put(set_dialer).delete(set_dialer),
        )
        .route("/proxies", get(proxies))
        .route("/proxies/{name}/delay", get(delay))
        .route("/group", get(groups))
        .route("/group/{name}/delay", get(delay))
        .route("/proxies/{name}", get(proxy).put(select).delete(unselect))
        .route(
            "/users",
            get(|State(app): State<App>| async move { Json(json!({"users":app.control.users()})) }),
        )
        .route("/rules", get(rules))
        .route("/stats", get(traffic_stats).delete(reset_traffic_stats))
        .route(
            "/stats/history",
            get(stats_history).delete(clear_stats_history),
        )
        .route("/connections", delete(close_all))
        .route("/connections/{id}", delete(close_one))
        .route("/restart", post(manage))
        .route("/network/changed", post(manage))
        .route("/upgrade", post(manage))
        .route("/upgrade/geo", post(manage))
        .route("/upgrade/ui", post(manage))
        .route("/dns/query", get(dns_query))
        .route("/cache/dns/flush", post(flush_dns))
        .route("/cache/fakeip/flush", post(flush_fakeip))
        .route("/mitm/ca.crt", get(mitm_ca_crt))
        .route("/mitm/ca", get(mitm_ca_info))
        .route("/mitm/ca/regenerate", post(mitm_ca_regenerate))
        .route("/mitm/hosts", get(mitm_hosts).put(put_mitm_hosts))
        .route("/mitm/rules", get(mitm_rules).post(create_mitm_rule))
        .route(
            "/mitm/rules/{id}",
            patch(update_mitm_rule).delete(delete_mitm_rule),
        )
        .route("/route/slots", get(route_slots))
        .route("/route/rules", get(route_rules).post(create_route_rule))
        .route(
            "/route/rules/{id}",
            patch(update_route_rule).delete(delete_route_rule),
        )
        .route(
            "/capture/status",
            get(capture_status).patch(patch_capture_status),
        )
        .route(
            "/capture/requests",
            get(capture_requests).delete(clear_capture_requests),
        )
        .route("/capture/requests/{id}", get(capture_request_detail))
        .route("/capture/requests/{id}/frames", get(capture_request_frames))
        .fallback(|| async { ControlError::NotFound })
        .layer(middleware::from_fn_with_state(app.clone(), authorize_rest))
        // 流接口自行鉴权，仅在 WebSocket 升级成功解析后接受查询参数 token。
        .route("/connections", get(stream::connections))
        .route("/logs", get(monitor::logs))
        .route("/memory", get(monitor::memory))
        .route("/traffic", get(stream::traffic))
        .route("/capture/ws", get(stream::capture_ws))
        .method_not_allowed_fallback(|| async {
            error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")
        })
        .with_state(app);
    let routes = match ui_dir {
        Some(dir) => routes.merge(ui::router(dir)),
        None => routes,
    };
    let routes = routes
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::PATCH,
                    Method::DELETE,
                ]),
        )
        .layer(middleware::from_fn(private_network_cors));
    axum::serve(listener, routes)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.changed().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyControl;

    #[async_trait::async_trait]
    impl Control for DummyControl {
        fn configs(&self) -> Value {
            json!({})
        }
        fn proxies(&self) -> Value {
            json!({})
        }
        fn rules(&self) -> Value {
            json!([])
        }
        fn connections(&self) -> Value {
            json!({})
        }
        fn traffic(&self) -> Value {
            json!({})
        }
        fn select(&self, _group: &str, _name: &str) -> Result<(), ControlError> {
            Ok(())
        }
        fn flush_fakeip(&self) -> Result<(), ControlError> {
            Ok(())
        }
    }

    fn test_app(secret: Option<&str>) -> (tokio::sync::watch::Sender<()>, App) {
        let (tx, lifetime) = tokio::sync::watch::channel(());
        let app = App {
            lifetime,
            control: Arc::new(DummyControl),
            secret: secret.map(Arc::from),
        };
        (tx, app)
    }

    #[test]
    fn loopback_authorize_allows_loopback_hosts_origins_and_blocks_cross_site() {
        let (_tx, app) = test_app(None);

        for host in [
            "localhost:9090",
            "LOCALHOST:9090",
            "127.0.0.1:9090",
            "127.0.0.2:9090",
            "[::1]:9090",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, host.parse().unwrap());
            assert!(
                app.authorize(&headers, None).is_ok(),
                "host {host} should be allowed"
            );
        }

        for origin in [
            "http://localhost:3000",
            "http://LOCALHOST:3000",
            "http://127.0.0.2:3000",
            "http://[::1]:3000",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, origin.parse().unwrap());
            assert!(
                app.authorize(&headers, None).is_ok(),
                "origin {origin} should be allowed"
            );
        }

        let mut bad_host = HeaderMap::new();
        bad_host.insert(header::HOST, "evil.example:9090".parse().unwrap());
        assert_eq!(
            app.authorize(&bad_host, None).unwrap_err().status(),
            StatusCode::FORBIDDEN
        );

        let mut bad_origin = HeaderMap::new();
        bad_origin.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert_eq!(
            app.authorize(&bad_origin, None).unwrap_err().status(),
            StatusCode::FORBIDDEN
        );

        for allowed_site in ["same-origin", "none"] {
            let mut headers = HeaderMap::new();
            headers.insert("sec-fetch-site", allowed_site.parse().unwrap());
            assert!(
                app.authorize(&headers, None).is_ok(),
                "site {allowed_site} should be allowed"
            );
        }

        for blocked_site in ["same-site", "cross-site"] {
            let mut headers = HeaderMap::new();
            headers.insert("sec-fetch-site", blocked_site.parse().unwrap());
            assert_eq!(
                app.authorize(&headers, None).unwrap_err().status(),
                StatusCode::FORBIDDEN,
                "site {blocked_site} without Origin should be blocked"
            );
        }

        // Loopback Origin + cross-site (e.g. localhost:3000 -> 127.0.0.1:19090) is allowed.
        for site in ["cross-site", "same-site"] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ORIGIN, "http://localhost:3000".parse().unwrap());
            headers.insert("sec-fetch-site", site.parse().unwrap());
            assert!(
                app.authorize(&headers, None).is_ok(),
                "loopback origin with {site} should be allowed"
            );
        }

        // Authenticated requests with a valid secret may come from cross-site dashboards.
        let (_tx2, auth_app) = test_app(Some("topsecret"));
        let mut authed = HeaderMap::new();
        authed.insert("sec-fetch-site", "cross-site".parse().unwrap());
        authed.insert(header::AUTHORIZATION, "Bearer topsecret".parse().unwrap());
        assert!(auth_app.authorize(&authed, None).is_ok());

        // Non-Bearer Authorization header does not block a valid WS ?token=...
        let mut basic_with_ws = HeaderMap::new();
        basic_with_ws.insert(header::AUTHORIZATION, "Basic dXNlcjpwYXNz".parse().unwrap());
        assert!(
            auth_app
                .authorize(&basic_with_ws, Some("topsecret"))
                .is_ok()
        );
    }

    struct CaptureMockControl;

    #[async_trait::async_trait]
    impl Control for CaptureMockControl {
        fn configs(&self) -> Value {
            json!({})
        }
        fn proxies(&self) -> Value {
            json!({})
        }
        fn rules(&self) -> Value {
            json!([])
        }
        fn connections(&self) -> Value {
            json!({})
        }
        fn traffic(&self) -> Value {
            json!({})
        }
        fn select(&self, _group: &str, _name: &str) -> Result<(), ControlError> {
            Ok(())
        }
        fn flush_fakeip(&self) -> Result<(), ControlError> {
            Ok(())
        }
        fn mitm_ca_pem(&self) -> Result<String, ControlError> {
            Ok("-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n".into())
        }
        fn capture_status(&self) -> Result<Value, ControlError> {
            Ok(json!({"capture_enabled": true, "mitm_enabled": true}))
        }
        fn patch_capture_status(&self, patch: Value) -> Result<Value, ControlError> {
            let obj = patch
                .as_object()
                .filter(|o| !o.is_empty())
                .ok_or(ControlError::Invalid)?;
            for (k, v) in obj {
                let valid = match k.as_str() {
                    "capture_enabled" | "mitm_enabled" => v.is_boolean(),
                    "max_connection_size" => v.is_u64(),
                    _ => false,
                };
                if !valid {
                    return Err(ControlError::Invalid);
                }
            }
            Ok(json!({"capture_enabled": true, "mitm_enabled": true}))
        }
        fn capture_requests(&self, query: CaptureRequestsQuery) -> Result<Value, ControlError> {
            Ok(json!({
                "requests": [],
                "limit": query.limit,
                "mitm": query.mitm,
                "rewritten": query.rewritten,
            }))
        }
        fn capture_request_detail(&self, id: u64) -> Result<Value, ControlError> {
            if id == 1 {
                Ok(json!({"id": 1}))
            } else {
                Err(ControlError::NotFound)
            }
        }
        fn clear_capture_requests(&self) -> Result<(), ControlError> {
            Ok(())
        }
        fn subscribe_capture(
            &self,
        ) -> Result<tokio::sync::broadcast::Receiver<String>, ControlError> {
            let (_tx, rx) = tokio::sync::broadcast::channel(16);
            Ok(rx)
        }
    }

    async fn raw_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let auth_hdr = auth
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = if let Some(b) = body {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Connection: close\r\n\r\n"
            )
        };
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, head.to_ascii_lowercase(), body.to_owned())
    }

    #[tokio::test]
    async fn capture_and_mitm_endpoints_auth_headers_and_input_validation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(
            listener,
            Some("topsecret".into()),
            Arc::new(CaptureMockControl),
        ));

        // 1. All MITM/capture endpoints require auth when secret is configured.
        for (method, path, body) in [
            ("GET", "/mitm/ca.crt", None),
            ("GET", "/capture/status", None),
            (
                "PATCH",
                "/capture/status",
                Some(r#"{"capture_enabled":false}"#),
            ),
            ("GET", "/capture/requests", None),
            ("DELETE", "/capture/requests", None),
            ("GET", "/capture/requests/1", None),
            ("GET", "/capture/ws", None),
            ("GET", "/capture/ws?token=%ZZ", None),
        ] {
            let (status, _, _) = raw_http(addr, method, path, None, body).await;
            assert_eq!(
                status, 401,
                "{method} {path} without secret must return 401"
            );
        }

        // 2. GET /mitm/ca.crt includes security headers (nosniff + no-store + content-type).
        let (status, head, body) =
            raw_http(addr, "GET", "/mitm/ca.crt", Some("topsecret"), None).await;
        assert_eq!(status, 200);
        assert!(head.contains("content-type: application/x-x509-ca-cert"));
        assert!(head.contains("x-content-type-options: nosniff"));
        assert!(head.contains("cache-control: no-store"));
        assert!(body.contains("BEGIN CERTIFICATE"));

        // 3. Invalid query params & path IDs return clean JSON 400 (no Axum/serde leakage).
        for bad_path in [
            "/capture/requests?limit=-1",
            "/capture/requests?limit=abc",
            "/capture/requests?mitm=maybe",
            "/capture/requests/not-a-number",
            "/capture/requests/-5",
        ] {
            let (status, head, body) =
                raw_http(addr, "GET", bad_path, Some("topsecret"), None).await;
            assert_eq!(status, 400, "{bad_path} must return 400");
            assert!(
                head.contains("content-type: application/json"),
                "{bad_path} must return JSON error"
            );
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(parsed["message"], "Bad request");
        }

        // 4. Empty query parameters are treated cleanly as None.
        let (status, _, body) = raw_http(
            addr,
            "GET",
            "/capture/requests?q=&host=&mitm=&rewritten=&limit=",
            Some("topsecret"),
            None,
        )
        .await;
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert!(parsed["limit"].is_null());
        assert!(parsed["mitm"].is_null());

        // 5. Missing ID returns 404 JSON; invalid PATCH bodies return 400 JSON.
        let (status, _, body) = raw_http(
            addr,
            "GET",
            "/capture/requests/999",
            Some("topsecret"),
            None,
        )
        .await;
        assert_eq!(status, 404);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["message"],
            "Not found"
        );

        for bad_body in [
            "{}",
            r#"{"unknown":true}"#,
            r#"{"capture_enabled":"yes"}"#,
            "not-json",
        ] {
            let (status, _, body) = raw_http(
                addr,
                "PATCH",
                "/capture/status",
                Some("topsecret"),
                Some(bad_body),
            )
            .await;
            assert_eq!(status, 400, "PATCH {bad_body} must return 400");
            assert_eq!(
                serde_json::from_str::<Value>(&body).unwrap()["message"],
                "Bad request"
            );
        }

        server.abort();
    }

    struct PolicyMockControl;

    #[async_trait::async_trait]
    impl Control for PolicyMockControl {
        fn configs(&self) -> Value {
            json!({"mode": "rule"})
        }
        fn config_overrides(&self) -> Result<Value, ControlError> {
            Ok(json!({"persist_enabled": false, "yaml_default": false, "count": 0, "items": []}))
        }
        fn proxies(&self) -> Value {
            json!({"default": {"name": "default", "type": "Selector", "all": ["DIRECT"], "now": "DIRECT", "history": []}})
        }
        fn dialers(&self, _name: Option<&str>) -> Result<Value, ControlError> {
            Ok(json!({"dialers": {}}))
        }
        fn set_dialer(&self, _name: &str, _choice: Option<&str>) -> Result<(), ControlError> {
            Ok(())
        }
        fn rules(&self) -> Value {
            json!([])
        }
        fn route_slots(&self) -> Result<Value, ControlError> {
            Ok(json!({"slots": ["default"]}))
        }
        fn route_rules(&self) -> Result<Value, ControlError> {
            Ok(json!({"slots": ["default"], "rules": [], "inactive": []}))
        }
        fn connections(&self) -> Value {
            json!({"connections": []})
        }
        fn close_connections(&self, _id: Option<&str>) -> Result<(), ControlError> {
            Ok(())
        }
        fn traffic(&self) -> Value {
            json!({"up": 0, "down": 0})
        }
        fn stats(&self, _scope: StatsScope) -> Result<Value, ControlError> {
            Ok(json!({"uploadTotal": 0, "downloadTotal": 0}))
        }
        fn stats_history(&self, _query: HistoryQuery) -> Result<Value, ControlError> {
            Ok(json!({"series": []}))
        }
        fn select(&self, _group: &str, _name: &str) -> Result<(), ControlError> {
            Ok(())
        }
        fn unselect(&self, _group: &str) -> Result<(), ControlError> {
            Ok(())
        }
        fn flush_dns(&self) -> Result<(), ControlError> {
            Ok(())
        }
        fn flush_fakeip(&self) -> Result<(), ControlError> {
            Ok(())
        }
        fn mitm_ca_info(&self) -> Result<Value, ControlError> {
            Ok(json!({"ready": false}))
        }
        fn mitm_hosts(&self) -> Result<Value, ControlError> {
            Ok(json!({"hosts": [], "excluded_hosts": []}))
        }
        fn mitm_rules(&self) -> Result<Value, ControlError> {
            Ok(json!({"rules": []}))
        }
        fn capture_status(&self) -> Result<Value, ControlError> {
            Ok(json!({"capture_enabled": false, "mitm_enabled": false}))
        }
        fn is_startup_config_path(&self, path: &str) -> bool {
            path == "/etc/calibox/startup.yaml"
        }
        async fn manage(&self, action: &str, _body: Value) -> Result<(), ControlError> {
            match action {
                "/configs" | "/network/changed" => Ok(()),
                _ => Err(ControlError::Unsupported),
            }
        }
    }

    #[tokio::test]
    async fn secretless_loopback_allows_status_selection_and_startup_reload_only() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, None, Arc::new(PolicyMockControl)));

        for (method, path, body, expected) in [
            ("GET", "/", None, 200),
            ("GET", "/version", None, 200),
            ("GET", "/warnings", None, 200),
            ("GET", "/configs", None, 200),
            ("GET", "/configs/overrides", None, 200),
            ("GET", "/proxies", None, 200),
            ("GET", "/proxies/default", None, 200),
            ("PUT", "/proxies/default", Some(r#"{"name":"DIRECT"}"#), 204),
            ("DELETE", "/proxies/default", None, 204),
            ("GET", "/group", None, 200),
            ("GET", "/dialers", None, 200),
            ("GET", "/dialers/edge", None, 200),
            ("PUT", "/dialers/edge", Some(r#"{"name":"DIRECT"}"#), 204),
            ("DELETE", "/dialers/edge", None, 204),
            ("GET", "/users", None, 200),
            ("GET", "/rules", None, 200),
            ("GET", "/route/slots", None, 200),
            ("GET", "/route/rules", None, 200),
            ("GET", "/stats", None, 200),
            ("GET", "/stats/history", None, 200),
            ("GET", "/connections", None, 200),
            ("DELETE", "/connections", None, 204),
            ("DELETE", "/connections/1", None, 204),
            ("POST", "/network/changed", None, 204),
            ("POST", "/cache/dns/flush", None, 204),
            ("POST", "/cache/fakeip/flush", None, 204),
            ("GET", "/mitm/ca", None, 200),
            ("GET", "/mitm/hosts", None, 200),
            ("GET", "/mitm/rules", None, 200),
            ("GET", "/capture/status", None, 200),
            ("PUT", "/configs", None, 204),
            ("PUT", "/configs", Some("{}"), 204),
            ("PUT", "/configs", Some(r#"{"path":"","payload":""}"#), 204),
            (
                "PUT",
                "/configs",
                Some(r#"{"path":"/etc/calibox/startup.yaml"}"#),
                204,
            ),
        ] {
            let (status, _, resp) = raw_http(addr, method, path, None, body).await;
            assert_eq!(
                status, expected,
                "{method} {path} ({body:?}) expected {expected}, got {status}: {resp}"
            );
        }

        for (method, path, body) in [
            (
                "PUT",
                "/configs",
                Some(r#"{"payload":"route: ['MATCH,DIRECT']"}"#),
            ),
            (
                "PUT",
                "/configs",
                Some(r#"{"path":"/etc/calibox/other.yaml"}"#),
            ),
            ("PATCH", "/configs", Some(r#"{"mode":"global"}"#)),
            ("DELETE", "/configs/overrides", None),
            ("DELETE", "/configs/overrides/mode", None),
            ("POST", "/restart", None),
            ("POST", "/upgrade", None),
            ("POST", "/upgrade/geo", None),
            ("POST", "/upgrade/ui", None),
            ("GET", "/mitm/ca.crt", None),
            ("POST", "/mitm/ca/regenerate", None),
            ("PUT", "/mitm/hosts", Some(r#"{"hosts":[]}"#)),
            (
                "POST",
                "/mitm/rules",
                Some(r#"{"rule":"^https?://a\\.test - reject"}"#),
            ),
            ("PATCH", "/mitm/rules/1", Some(r#"{"enabled":false}"#)),
            ("DELETE", "/mitm/rules/1", None),
            (
                "PATCH",
                "/capture/status",
                Some(r#"{"capture_enabled":true}"#),
            ),
            ("GET", "/capture/requests", None),
            ("DELETE", "/capture/requests", None),
            ("GET", "/capture/requests/1", None),
            ("GET", "/capture/requests/1/frames", None),
            ("GET", "/capture/ws", None),
            ("GET", "/capture/ws?exchange_id=bad", None),
            ("POST", "/route/rules", Some(r#"{"rule":"MATCH,DIRECT"}"#)),
            ("PATCH", "/route/rules/1", Some(r#"{"enabled":false}"#)),
            ("DELETE", "/route/rules/1", None),
            ("DELETE", "/stats", None),
            ("DELETE", "/stats/history", None),
            ("GET", "/config/file", None),
            (
                "PUT",
                "/config/file",
                Some(r#"{"content":"route: ['MATCH,DIRECT']","revision":"00","apply":false}"#),
            ),
            (
                "POST",
                "/config/file/check",
                Some(r#"{"content":"route: ['MATCH,DIRECT']"}"#),
            ),
        ] {
            let (status, head, resp) = raw_http(addr, method, path, None, body).await;
            assert_eq!(
                status, 403,
                "{method} {path} ({body:?}) without secret must return 403, got {status}: {resp}"
            );
            assert!(head.contains("content-type: application/json"));
            let parsed: Value = serde_json::from_str(&resp).unwrap();
            let msg = parsed["message"].as_str().unwrap_or("");
            assert!(
                msg.contains("api.secret"),
                "expected clear explanation in 403 response for {method} {path}, got {msg:?}"
            );
        }

        server.abort();
    }
}
