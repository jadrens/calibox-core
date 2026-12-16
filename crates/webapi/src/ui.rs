use axum::{
    Router,
    extract::{Path as AxumPath, State},
    http::{StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use std::{
    ffi::OsStr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

const MAX_ASSET_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone)]
struct UiState {
    root: Arc<PathBuf>,
}

pub(crate) fn router(ui_dir: PathBuf) -> Router {
    let state = UiState {
        root: Arc::new(ui_dir),
    };
    Router::new()
        .route("/ui", get(|| async { Redirect::permanent("/ui/") }))
        .route("/ui/", get(serve_index))
        .route("/ui/{*path}", get(serve_asset))
        .with_state(state)
}

async fn serve_index(State(state): State<UiState>) -> Response {
    serve_relative(&state.root, Path::new("index.html"), false).await
}

async fn serve_asset(
    State(state): State<UiState>,
    AxumPath(raw_path): AxumPath<String>,
) -> Response {
    let Some(rel) = sanitize_relative_path(&raw_path) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let allow_spa_fallback = rel.extension().is_none() && !raw_path.ends_with('/');
    serve_relative(&state.root, &rel, allow_spa_fallback).await
}

fn sanitize_relative_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let mut clean = PathBuf::new();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!clean.as_os_str().is_empty()).then_some(clean)
}

async fn serve_relative(root: &Path, rel: &Path, allow_spa_fallback: bool) -> Response {
    let root = root.to_path_buf();
    let rel = rel.to_path_buf();
    let result =
        tokio::task::spawn_blocking(move || read_ui_file(&root, &rel, allow_spa_fallback)).await;
    match result {
        Ok(Ok(Some((bytes, content_type)))) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, content_type)],
            bytes,
        )
            .into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn read_ui_file(
    root: &Path,
    rel: &Path,
    allow_spa_fallback: bool,
) -> std::result::Result<Option<(Vec<u8>, &'static str)>, StatusCode> {
    let Ok(canon_root) = std::fs::canonicalize(root) else {
        return Ok(None);
    };
    let mut candidate = root.join(rel);
    if std::fs::metadata(&candidate).is_ok_and(|meta| meta.is_dir()) {
        candidate = candidate.join("index.html");
    }
    let canon_target = match std::fs::canonicalize(&candidate) {
        Ok(path) => path,
        Err(_) if allow_spa_fallback => match std::fs::canonicalize(root.join("index.html")) {
            Ok(path) => path,
            Err(_) => return Ok(None),
        },
        Err(_) => return Ok(None),
    };
    if !canon_target.starts_with(&canon_root) {
        return Err(StatusCode::NOT_FOUND);
    }
    let meta = std::fs::metadata(&canon_target).map_err(|_| StatusCode::NOT_FOUND)?;
    if !meta.is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_ASSET_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let bytes = std::fs::read(&canon_target).map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Some((bytes, content_type(&canon_target))))
}

fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(OsStr::to_str)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "webmanifest") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain; charset=utf-8",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}
