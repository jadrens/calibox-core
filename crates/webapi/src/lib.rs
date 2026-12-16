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
    routing::{delete, get, post},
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

    /// 原子校验策略组、成员并切换。
    fn select(&self, group: &str, name: &str) -> Result<(), ControlError>;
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
    fn flush_fakeip(&self) -> Result<(), ControlError>;

    /// 可选。整体校验并应用 PATCH 对象。
    fn patch_configs(&self, _patch: Value) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }

    /// 可选。None 表示全部连接。
    fn close_connections(&self, _id: Option<&str>) -> Result<(), ControlError> {
        Err(ControlError::Unsupported)
    }
}

/// 控制操作失败原因。HTTP 层只返回固定消息，避免泄漏运行时错误中的配置。
#[derive(Debug, Clone, Copy)]
pub enum ControlError {
    Invalid,
    InvalidDialer,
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
            Self::NotFound => (StatusCode::NOT_FOUND, "Not found"),
            Self::Timeout => (StatusCode::GATEWAY_TIMEOUT, "Delay test failed"),
            Self::Unsupported => (StatusCode::NOT_IMPLEMENTED, "Not implemented"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "Internal error"),
        };
        error(status, message)
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "message": message }))).into_response()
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
            return Err(ControlError::Invalid.into_response());
        }
        let Some(secret) = &self.secret else {
            // 同时约束普通请求和不受 CORS 限制的浏览器 WebSocket。
            if let Some(origin) = headers.get(header::ORIGIN) {
                let uri = Uri::try_from(origin.as_bytes()).ok();
                if !matches!(
                    uri.as_ref().and_then(Uri::host),
                    Some("localhost" | "127.0.0.1" | "[::1]")
                ) {
                    return Err(error(
                        StatusCode::FORBIDDEN,
                        "Remote origin requires a secret",
                    ));
                }
            }
            return Ok(());
        };

        let token = match headers.get(header::AUTHORIZATION) {
            Some(value) => value
                .to_str()
                .ok()
                .and_then(|value| value.split_once(' '))
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
                .map(|(_, token)| token),
            None => ws_token,
        };
        if token.is_some_and(|token| bool::from(secret.as_bytes().ct_eq(token.as_bytes()))) {
            return Ok(());
        }
        Err((
            [(header::WWW_AUTHENTICATE, "Bearer")],
            error(StatusCode::UNAUTHORIZED, "Unauthorized"),
        )
            .into_response())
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
    let patch: Value = serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?;
    if !patch.is_object() {
        return Err(ControlError::Invalid);
    }
    app.control.patch_configs(patch)?;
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
    pub url: String,
    pub timeout: Option<u64>,
    pub expected: Option<String>,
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
async fn manage(State(app): State<App>, uri: Uri, body: Bytes) -> Result<StatusCode, ControlError> {
    let body = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).map_err(|_| ControlError::Invalid)?
    };
    if !body.is_object() {
        return Err(ControlError::Invalid);
    }
    app.control.manage(uri.path(), body).await?;
    Ok(StatusCode::NO_CONTENT)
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
        "meta": false,
    }))
}

async fn configs(State(app): State<App>) -> Result<Json<Value>, ControlError> {
    snapshot::configs(app.control.configs()).map(Json)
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
    let (_life, lifetime) = tokio::sync::watch::channel(());
    let app = App {
        lifetime,
        control,
        secret: secret.filter(|s| !s.is_empty()).map(Arc::from),
    };
    let routes = Router::new()
        .route("/", get(|| async { Json(json!({"hello": "clash"})) }))
        .route("/version", get(version))
        .route("/configs", get(configs).patch(patch_configs).put(manage))
        .route("/dialers", get(dialers))
        .route(
            "/dialers/{name}",
            get(dialer).put(set_dialer).delete(set_dialer),
        )
        .route("/proxies", get(proxies))
        .route("/proxies/{name}/delay", get(delay))
        .route("/group", get(groups))
        .route("/group/{name}/delay", get(delay))
        .route("/proxies/{name}", get(proxy).put(select))
        .route(
            "/users",
            get(|State(app): State<App>| async move { Json(json!({"users":app.control.users()})) }),
        )
        .route("/rules", get(rules))
        .route("/connections", delete(close_all))
        .route("/connections/{id}", delete(close_one))
        .route("/restart", post(manage))
        .route("/upgrade", post(manage))
        .route("/upgrade/geo", post(manage))
        .route("/upgrade/ui", post(manage))
        .route("/dns/query", get(dns_query))
        .route("/cache/dns/flush", post(flush_dns))
        .route("/cache/fakeip/flush", post(flush_fakeip))
        .fallback(|| async { ControlError::NotFound })
        .layer(middleware::from_fn_with_state(app.clone(), authorize_rest))
        // 两个流接口自行鉴权，仅在 WebSocket 升级成功解析后接受查询参数 token。
        .route("/connections", get(stream::connections))
        .route("/logs", get(monitor::logs))
        .route("/memory", get(monitor::memory))
        .route("/traffic", get(stream::traffic))
        .method_not_allowed_fallback(|| async {
            error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")
        })
        .with_state(app);
    let routes = match ui_dir {
        Some(dir) => routes.merge(ui::router(dir)),
        None => routes,
    };
    let routes = routes.layer(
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
    );
    axum::serve(listener, routes).await?;
    Ok(())
}
