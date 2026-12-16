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

async fn respond(app: App, req: Request, feed: Feed) -> Response {
    let (mut parts, _) = req.into_parts();
    let upgrade = if parts.headers.contains_key(header::UPGRADE) {
        match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
            Ok(ws) => Some(ws),
            Err(_) => return ControlError::Invalid.into_response(),
        }
    } else {
        None
    };
    let Ok(Query(options)) = Query::<Options>::try_from_uri(&parts.uri) else {
        return ControlError::Invalid.into_response();
    };
    let token = upgrade.as_ref().and(options.token.as_deref());
    if let Err(response) = app.authorize(&parts.headers, token) {
        return response;
    }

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
