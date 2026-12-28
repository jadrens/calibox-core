use std::{convert::Infallible, sync::Arc, time::Duration};

use axum::{
    Json,
    body::Body,
    extract::{
        FromRequestParts, Query, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::header,
    response::{IntoResponse, Response},
};
use futures_util::stream;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::{MissedTickBehavior, interval, timeout};

use super::{App, Control, ControlError};

#[derive(Deserialize)]
struct Options {
    token: Option<String>,
    interval: Option<u64>,
}

enum Feed {
    Connections,
    Traffic,
}

impl Feed {
    fn snapshot(&self, control: &dyn Control) -> Value {
        match self {
            Self::Connections => control.connections(),
            Self::Traffic => control.traffic(),
        }
    }
}

pub(super) async fn connections(State(app): State<App>, req: Request) -> Response {
    respond(app, req, Feed::Connections).await
}

pub(super) async fn traffic(State(app): State<App>, req: Request) -> Response {
    respond(app, req, Feed::Traffic).await
}

#[derive(Deserialize)]
struct CaptureWsOptions {
    token: Option<String>,
    exchange_id: Option<u64>,
}

pub(super) async fn capture_ws(State(app): State<App>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    let ws = WebSocketUpgrade::from_request_parts(&mut parts, &()).await;
    let Ok(Query(options)) = Query::<CaptureWsOptions>::try_from_uri(&parts.uri) else {
        if let Err(response) = app.authorize(&parts.headers, None) {
            return response;
        }
        if let Err(err) = app.require_secret("Streaming captured traffic requires api.secret") {
            return err.into_response();
        }
        return ControlError::Invalid.into_response();
    };
    let upgrade = match ws {
        Ok(ws) => {
            let token = options.token.as_deref().filter(|t| !t.is_empty());
            if let Err(response) = app.authorize(&parts.headers, token) {
                return response;
            }
            if let Err(err) = app.require_secret("Streaming captured traffic requires api.secret") {
                return err.into_response();
            }
            ws
        }
        Err(rejection) => {
            if let Err(response) = app.authorize(&parts.headers, None) {
                return response;
            }
            if let Err(err) = app.require_secret("Streaming captured traffic requires api.secret") {
                return err.into_response();
            }
            return rejection.into_response();
        }
    };
    let rx = match app.control.subscribe_capture() {
        Ok(rx) => rx,
        Err(err) => return err.into_response(),
    };
    let filter_exchange_id = options.exchange_id;
    let mut lifetime = app.lifetime;
    upgrade
        .max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| async move {
            tokio::select! {
                _ = lifetime.changed() => (),
                _ = publish_capture(socket, rx, filter_exchange_id) => (),
            }
        })
}

fn matches_exchange_filter(payload: &str, filter_id: u64) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(payload) else {
        return false;
    };
    if val.get("exchange_id").and_then(Value::as_u64) == Some(filter_id) {
        return true;
    }
    if val
        .get("data")
        .and_then(|d| d.get("id"))
        .and_then(Value::as_u64)
        == Some(filter_id)
    {
        return true;
    }
    val.get("id").and_then(Value::as_u64) == Some(filter_id)
}

fn capture_lagged_message(skipped: u64) -> Message {
    Message::Text(
        serde_json::json!({ "type": "lagged", "skipped": skipped })
            .to_string()
            .into(),
    )
}

async fn publish_capture(
    mut socket: WebSocket,
    mut rx: tokio::sync::broadcast::Receiver<String>,
    filter_exchange_id: Option<u64>,
) {
    loop {
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Ok(payload) => {
                        if let Some(target_id) = filter_exchange_id
                            && !matches_exchange_filter(&payload, target_id)
                        {
                            continue;
                        }
                        let message = Message::Text(payload.into());
                        if !matches!(timeout(Duration::from_secs(10), socket.send(message)).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        // Tell the client its view has gaps so it can reload the list.
                        let notice = capture_lagged_message(skipped);
                        if !matches!(timeout(Duration::from_secs(10), socket.send(notice)).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

async fn respond(app: App, req: Request, feed: Feed) -> Response {
    let (mut parts, _) = req.into_parts();
    let ws = WebSocketUpgrade::from_request_parts(&mut parts, &()).await;
    let Ok(Query(options)) = Query::<Options>::try_from_uri(&parts.uri) else {
        return ControlError::Invalid.into_response();
    };
    let upgrade = match ws {
        Ok(ws) => {
            let token = options.token.as_deref().filter(|t| !t.is_empty());
            if let Err(response) = app.authorize(&parts.headers, token) {
                return response;
            }
            Some(ws)
        }
        Err(rejection) => {
            if let Err(response) = app.authorize(&parts.headers, None) {
                return response;
            }
            if super::monitor::is_ws_upgrade_attempt(&parts.headers) {
                return rejection.into_response();
            }
            None
        }
    };

    let millis = options.interval.unwrap_or(1000);
    if !(100..=60_000).contains(&millis) {
        return ControlError::Invalid.into_response();
    }
    let mut ticks = interval(Duration::from_millis(millis));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut lifetime = app.lifetime;
    if let Some(ws) = upgrade {
        return ws
            .max_message_size(64 * 1024)
            .max_frame_size(64 * 1024)
            .on_upgrade(move |socket| async move {
                tokio::select! { _ = lifetime.changed() => (), _ = publish(socket, app.control, feed, ticks) => () }
            });
    }

    if matches!(feed, Feed::Connections) {
        return Json(app.control.connections()).into_response();
    }

    // Clash HTTP 流每行一个 JSON 对象。由客户端读取驱动，不为慢连接积压快照。
    let lines = stream::unfold((ticks, app.control), |(mut ticks, control)| async move {
        ticks.tick().await;
        let mut line = control.traffic().to_string();
        line.push('\n');
        Some((Ok::<_, Infallible>(line), (ticks, control)))
    });
    (
        [(header::CONTENT_TYPE, "application/json")],
        Body::from_stream(futures_util::StreamExt::take_until(lines, async move {
            lifetime.changed().await
        })),
    )
        .into_response()
}

async fn publish(
    mut socket: WebSocket,
    control: Arc<dyn Control>,
    feed: Feed,
    mut ticks: tokio::time::Interval,
) {
    loop {
        tokio::select! {
            _ = ticks.tick() => {
                let message = Message::Text(feed.snapshot(control.as_ref()).to_string().into());
                if !matches!(timeout(Duration::from_secs(10), socket.send(message)).await, Ok(Ok(()))) {
                    break;
                }
            }
            incoming = socket.recv() => {
                // axum 自动处理 Ping。及时读取 Close 和连接错误。
                match incoming {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}
