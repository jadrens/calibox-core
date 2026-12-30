use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use calibox_webapi::{Control, ControlError, serve, serve_with_ui};
use futures_util::StreamExt;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use tokio::{net::TcpListener, time::timeout};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Error, client::IntoClientRequest},
};

const GROUP: &str = "策略 / 1";
const PATH: &str = "/proxies/%E7%AD%96%E7%95%A5%20%2F%201";
const LIMIT: Duration = Duration::from_secs(3);

#[test]
fn public_api_matches_workspace_contract() {
    fn check_serve<F: Future<Output = anyhow::Result<()>> + Send + 'static>(
        _: fn(TcpListener, Option<String>, Arc<dyn Control>) -> F,
    ) {
    }
    check_serve(serve);
    let _: Arc<dyn Control> = Arc::new(Mock::default());
    let _: fn(&Mock, Value) -> Result<(), ControlError> = Mock::patch_configs;
}

#[derive(Default)]
struct Mock {
    selected: AtomicBool,
    flushed: AtomicBool,
    closed: Mutex<Vec<Option<String>>>,
    capture: std::sync::OnceLock<tokio::sync::broadcast::Sender<String>>,
}

impl Mock {
    fn capture_tx(&self) -> &tokio::sync::broadcast::Sender<String> {
        self.capture
            .get_or_init(|| tokio::sync::broadcast::channel(4).0)
    }
}

impl Control for Mock {
    fn subscribe_capture(&self) -> Result<tokio::sync::broadcast::Receiver<String>, ControlError> {
        Ok(self.capture_tx().subscribe())
    }

    fn configs(&self) -> Value {
        json!({"mode":"rule","mixed-port":7890,"secret":String::new(),
               "persist-runtime-config":true,"persisted-overrides-count":2,
               "dns": {
                   "ns":["https://dns.example.test/private?ca-file=local.pem", "system", "tls://[::1]:853?sni=dns.test", "invalid"],
                   "base-ns":["local", "127.0.0.1:5353", "::1", null],
                   "proxy-ns":["https://dns.example.test/proxy?sni=dns.test", "1.1.1.1"],
                   "update-ns":["tls://223.5.5.5:853", null]
               },
               "authentication":[],"tun":{"enable":true,"private-key":null}})
    }

    fn config_overrides(&self) -> Result<Value, ControlError> {
        Ok(json!({
            "persist_enabled": true,
            "yaml_default": false,
            "count": 2,
            "items": [
                {
                    "key": "mode",
                    "category": "general",
                    "value": "global",
                    "base_value": "rule",
                    "active": true,
                    "updated_at": 1700000000
                },
                {
                    "key": "dns.ns",
                    "category": "dns",
                    "value": ["https://dns.example.test/secret-token?ca-file=local.pem", "1.1.1.1"],
                    "base_value": ["https://base.example.test/private?foo=1"],
                    "active": true,
                    "updated_at": 1700000001
                }
            ]
        }))
    }

    fn delete_config_override(&self, key: Option<&str>) -> Result<Value, ControlError> {
        match key {
            Some("unknown") => Err(ControlError::Invalid),
            Some("missing") => Err(ControlError::NotFound),
            _ => Ok(json!({
                "persist_enabled": true,
                "yaml_default": false,
                "count": 0,
                "items": []
            })),
        }
    }

    fn proxies(&self) -> Value {
        let now = if self.selected.load(Ordering::Relaxed) {
            "香港"
        } else {
            "DIRECT"
        };
        json!({ (GROUP): {"name": GROUP, "type":"Selector", "now":now, "all":["DIRECT","香港"],
            "password":null, "history":[{"delay":1, "token":null}]} })
    }

    fn rules(&self) -> Value {
        json!([{"type":"ProcessName","payload":"curl","proxy":GROUP},
               {"type":"GeoSite","payload":"cn","proxy":"DIRECT"},
               {"type":"GeoIP","payload":"CN","proxy":"DIRECT"}])
    }

    fn connections(&self) -> Value {
        json!({"connections":[],"uploadTotal":100,"downloadTotal":200})
    }

    fn traffic(&self) -> Value {
        json!({"up":1,"down":2})
    }

    fn select(&self, group: &str, name: &str) -> Result<(), ControlError> {
        if group != GROUP {
            return Err(ControlError::NotFound);
        }
        if name != "香港" {
            return Err(ControlError::Invalid);
        }
        self.selected.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn unselect(&self, group: &str) -> Result<(), ControlError> {
        if group != GROUP {
            return Err(ControlError::NotFound);
        }
        self.selected.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn flush_fakeip(&self) -> Result<(), ControlError> {
        self.flushed.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn close_connections(&self, id: Option<&str>) -> Result<(), ControlError> {
        self.closed.lock().unwrap().push(id.map(String::from));
        Ok(())
    }
}

struct Server {
    addr: SocketAddr,
    control: Arc<Mock>,
    client: Client,
    token: String,
}

impl Server {
    async fn start(protected: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = format!("test+{}&", addr.port());
        let control = Arc::new(Mock::default());
        tokio::spawn(serve(
            listener,
            protected.then(|| token.clone()),
            control.clone(),
        ));
        let client = Client::builder().timeout(LIMIT).no_proxy().build().unwrap();
        Self {
            addr,
            control,
            client,
            token,
        }
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("http://{}{path}", self.addr))
    }

    async fn get(&self, path: &str) -> Value {
        self.request(Method::GET, path)
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn rest_auth_precedes_mutations_and_query_tokens_only_work_with_websockets() {
    let s = Server::start(true).await;
    for (method, path) in [
        (Method::GET, "/version"),
        (Method::GET, "/configs"),
        (Method::GET, "/traffic"),
        (Method::GET, "/connections"),
        (Method::GET, "/proxies"),
        (Method::GET, "/rules"),
        (Method::PUT, PATH),
        (Method::DELETE, "/connections"),
        (Method::POST, "/cache/fakeip/flush"),
    ] {
        let res = s
            .request(method, path)
            .query(&[("token", &s.token)])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(res.headers()["www-authenticate"], "Bearer");
        assert_eq!(
            res.json::<Value>().await.unwrap(),
            json!({"message":"Unauthorized"})
        );
    }
    assert!(!s.control.flushed.load(Ordering::Relaxed));
    assert!(s.control.closed.lock().unwrap().is_empty());

    let res = s
        .request(Method::OPTIONS, PATH)
        .header("origin", "http://localhost:3000")
        .header("access-control-request-method", "PUT")
        .header(
            "access-control-request-headers",
            "authorization,content-type",
        )
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success());
    assert_eq!(res.headers()["access-control-allow-origin"], "*");
}

#[tokio::test]
async fn public_local_requests_and_browser_origin_guard() {
    let s = Server::start(false).await;
    for origin in [
        "http://localhost:3000",
        "http://127.0.0.1",
        "http://[::1]:9090",
    ] {
        let res = s
            .request(Method::GET, "/configs")
            .header("origin", origin)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
    assert_eq!(
        s.request(Method::GET, "/").send().await.unwrap().status(),
        StatusCode::OK
    );
    let res = s
        .request(Method::POST, "/cache/fakeip/flush")
        .header("origin", "https://example.org")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(!s.control.flushed.load(Ordering::Relaxed));
}

#[tokio::test]
async fn snapshots_follow_clash_envelopes_and_encoded_names() {
    let s = Server::start(true).await;
    let ver = s.get("/version").await;
    let release = include_str!("../../../VERSION").trim();
    let number = release.rsplit('v').next().unwrap();
    assert_eq!(ver["version"], json!(format!("calibox-core {number}")));
    assert_eq!(ver["meta"], json!(true));

    let preflight = s
        .request(Method::OPTIONS, "/version")
        .header("Origin", "https://board.example")
        .header("Access-Control-Request-Method", "GET")
        .header("Access-Control-Request-Private-Network", "true")
        .send()
        .await
        .unwrap();
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-private-network")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        s.get("/configs").await,
        json!({"mode":"rule","mixed-port":7890,"tun":{"enable":true},
            "persist-runtime-config": true,
            "persisted-overrides-count": 2,
            "dns": {
                "ns":["https://dns.example.test", "system", "tls://[::1]:853"],
                "base-ns":["local", "127.0.0.1:5353", "::1"],
                "proxy-ns":["https://dns.example.test", "1.1.1.1"],
                "update-ns":["tls://223.5.5.5:853"]
            }
        })
    );
    let expected = json!({"name": GROUP, "type":"Selector", "now":"DIRECT",
        "all":["DIRECT","香港"], "history":[{"delay":1}]});
    assert_eq!(s.get("/proxies").await["proxies"][GROUP], expected);
    assert_eq!(s.get(PATH).await, expected);
    assert_eq!(s.get("/rules").await["rules"], s.control.rules());
    assert_eq!(s.get("/connections").await, s.control.connections());

    let res = s
        .request(Method::GET, "/proxies/missing")
        .bearer_auth(&s.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(res.json::<Value>().await.unwrap()["message"].is_string());
}

#[tokio::test]
async fn selection_checks_bad_input_and_updates_the_snapshot() {
    let s = Server::start(true).await;
    for body in ["{", "{}", r#"{"name":""}"#, r#"{"name":"missing"}"#] {
        let res = s
            .request(Method::PUT, PATH)
            .bearer_auth(&s.token)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(s.get(PATH).await["now"], "DIRECT");
    let res = s
        .request(Method::PUT, PATH)
        .bearer_auth(&s.token)
        .json(&json!({"name":"香港"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(s.get(PATH).await["now"], "香港");

    let res = s
        .request(Method::DELETE, PATH)
        .bearer_auth(&s.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(s.get(PATH).await["now"], "DIRECT");
}

#[tokio::test]
async fn mutations_are_delegated_and_unsupported_operations_are_explicit() {
    let s = Server::start(true).await;
    for (method, path) in [
        (Method::DELETE, "/connections/123"),
        (Method::DELETE, "/connections"),
        (Method::POST, "/cache/fakeip/flush"),
    ] {
        let res = s
            .request(method, path)
            .bearer_auth(&s.token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
    }
    assert_eq!(
        *s.control.closed.lock().unwrap(),
        [Some("123".to_owned()), None]
    );
    assert!(s.control.flushed.load(Ordering::Relaxed));
    let res = s
        .request(Method::PATCH, "/configs")
        .bearer_auth(&s.token)
        .json(&json!({"mode":"global"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn http_traffic_streams_json_lines_and_rejects_zero_interval() {
    let s = Server::start(true).await;
    let res = s
        .request(Method::GET, "/traffic?interval=0")
        .bearer_auth(&s.token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let mut res = s
        .request(Method::GET, "/traffic?interval=100")
        .bearer_auth(&s.token)
        .send()
        .await
        .unwrap();
    let mut buf = vec![];
    while buf.iter().filter(|&&b| b == b'\n').count() < 2 {
        buf.extend_from_slice(&res.chunk().await.unwrap().unwrap());
    }
    for line in buf.split(|&b| b == b'\n').take(2) {
        assert_eq!(
            serde_json::from_slice::<Value>(line).unwrap(),
            s.control.traffic()
        );
    }
}

#[tokio::test]
async fn websocket_rejects_missing_or_invalid_credentials_before_upgrade() {
    let s = Server::start(true).await;
    for path in ["/connections", "/traffic?token=wrong"] {
        let url = format!("ws://{}{path}", s.addr);
        let err = timeout(LIMIT, connect_async(url))
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(err,Error::Http(res) if res.status()==StatusCode::UNAUTHORIZED));
    }
}

#[tokio::test]
async fn websocket_supports_encoded_query_and_bearer_and_repeats_snapshots() {
    let s = Server::start(true).await;
    let mut traffic =
        reqwest::Url::parse(&format!("ws://{}/traffic?interval=100", s.addr)).unwrap();
    traffic.query_pairs_mut().append_pair("token", &s.token);
    let traffic = traffic.as_str().into_client_request().unwrap();
    let mut connections = format!("ws://{}/connections?interval=100", s.addr)
        .into_client_request()
        .unwrap();
    connections.headers_mut().insert(
        "authorization",
        format!("Bearer {}", s.token).parse().unwrap(),
    );
    for (request, expected) in [
        (traffic, s.control.traffic()),
        (connections, s.control.connections()),
    ] {
        let (mut ws, _) = timeout(LIMIT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        for _ in 0..2 {
            let msg = timeout(LIMIT, ws.next()).await.unwrap().unwrap().unwrap();
            assert!(msg.is_text());
            assert_eq!(
                serde_json::from_str::<Value>(msg.to_text().unwrap()).unwrap(),
                expected
            );
        }
        ws.close(None).await.unwrap();
    }
}

#[tokio::test]
async fn static_ui_routes_serve_dashboard_without_rest_token_and_block_escapes() {
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let root = std::env::temp_dir().join(format!(
        "calibox-webapi-ui-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _cleanup = TempDir(root.clone());
    let ui_dir = root.join("ui");
    std::fs::create_dir_all(ui_dir.join("assets")).unwrap();
    std::fs::write(ui_dir.join("index.html"), b"<html>panel</html>").unwrap();
    std::fs::write(ui_dir.join("assets/app.js"), b"console.log('ok');").unwrap();
    std::fs::write(root.join("secret.txt"), b"top-secret").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("secret.txt"), ui_dir.join("leak.txt")).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = "secret-token".to_owned();
    tokio::spawn(serve_with_ui(
        listener,
        Some(token.clone()),
        Some(ui_dir),
        Arc::new(Mock::default()),
    ));

    let client = Client::builder()
        .timeout(LIMIT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let redir = client
        .get(format!("http://{addr}/ui"))
        .send()
        .await
        .unwrap();
    assert_eq!(redir.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(redir.headers()[reqwest::header::LOCATION], "/ui/");

    let index = client
        .get(format!("http://{addr}/ui/"))
        .send()
        .await
        .unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    assert_eq!(
        index.headers()[reqwest::header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(index.text().await.unwrap(), "<html>panel</html>");

    let asset = client
        .get(format!("http://{addr}/ui/assets/app.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(asset.status(), StatusCode::OK);
    assert_eq!(
        asset.headers()[reqwest::header::CONTENT_TYPE],
        "application/javascript; charset=utf-8"
    );
    assert_eq!(asset.text().await.unwrap(), "console.log('ok');");

    // Extensionless client route falls back to index.html for SPA routing.
    let spa = client
        .get(format!("http://{addr}/ui/proxies"))
        .send()
        .await
        .unwrap();
    assert_eq!(spa.status(), StatusCode::OK);
    assert_eq!(spa.text().await.unwrap(), "<html>panel</html>");

    // Missing asset with extension returns 404.
    let missing = client
        .get(format!("http://{addr}/ui/assets/missing.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Raw HTTP path traversal (bypassing client-side URL normalization) is rejected by /ui handler.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut raw = tokio::net::TcpStream::connect(addr).await.unwrap();
        raw.write_all(
            b"GET /ui/%2e%2e/secret.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        raw.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 400 ") || resp.starts_with("HTTP/1.1 404 "),
            "unexpected traversal response: {resp}"
        );
    }
    #[cfg(unix)]
    {
        let symlink = client
            .get(format!("http://{addr}/ui/leak.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(symlink.status(), StatusCode::NOT_FOUND);
    }

    // REST endpoints still require authorization even when /ui is mounted.
    let unauth = client
        .get(format!("http://{addr}/proxies"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let auth = client
        .get(format!("http://{addr}/proxies"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(auth.status(), StatusCode::OK);
}

#[tokio::test]
async fn config_overrides_endpoints_sanitize_nameservers_and_map_errors() {
    let s = Server::start(true).await;

    let cfgs = s.get("/configs").await;
    assert_eq!(cfgs["persist-runtime-config"], json!(true));
    assert_eq!(cfgs["persisted-overrides-count"], json!(2));

    let overrides = s.get("/configs/overrides").await;
    assert_eq!(overrides["persist_enabled"], json!(true));
    assert_eq!(overrides["count"], json!(2));
    let items = overrides["items"].as_array().unwrap();
    assert_eq!(items[0]["key"], json!("mode"));
    assert_eq!(items[1]["key"], json!("dns.ns"));
    assert_eq!(
        items[1]["value"],
        json!(["https://dns.example.test", "1.1.1.1"])
    );
    assert_eq!(items[1]["base_value"], json!(["https://base.example.test"]));

    let bad = s
        .request(Method::DELETE, "/configs/overrides/unknown")
        .bearer_auth(&s.token)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let missing = s
        .request(Method::DELETE, "/configs/overrides/missing")
        .bearer_auth(&s.token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let deleted = s
        .request(Method::DELETE, "/configs/overrides/dns.ns")
        .bearer_auth(&s.token)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    assert_eq!(deleted.json::<Value>().await.unwrap()["count"], json!(0));

    let cleared = s
        .request(Method::DELETE, "/configs/overrides")
        .bearer_auth(&s.token)
        .send()
        .await
        .unwrap();
    assert_eq!(cleared.status(), StatusCode::OK);
    assert_eq!(cleared.json::<Value>().await.unwrap()["count"], json!(0));
}

#[tokio::test]
async fn capture_websocket_reports_skipped_messages_when_it_lags() {
    let s = Server::start(true).await;
    let mut url = reqwest::Url::parse(&format!("ws://{}/capture/ws", s.addr)).unwrap();
    url.query_pairs_mut().append_pair("token", &s.token);
    let (mut ws, _) = timeout(LIMIT, connect_async(url.as_str()))
        .await
        .unwrap()
        .unwrap();
    let tx = s.control.capture_tx();
    timeout(LIMIT, async {
        while tx.receiver_count() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Overflow the 4-slot channel before the publisher gets to run.
    for id in 0..20 {
        tx.send(json!({ "type": "exchange", "id": id }).to_string())
            .unwrap();
    }
    let mut seen = Vec::new();
    for _ in 0..5 {
        let msg = timeout(LIMIT, ws.next()).await.unwrap().unwrap().unwrap();
        seen.push(serde_json::from_str::<Value>(msg.to_text().unwrap()).unwrap());
    }
    assert_eq!(seen[0], json!({ "type": "lagged", "skipped": 16 }));
    let ids: Vec<_> = seen[1..]
        .iter()
        .map(|v| v["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, [16, 17, 18, 19]);
}

struct ConfigFileMock {
    manage_enabled: bool,
    revision: Mutex<String>,
    content: Mutex<String>,
    writable: bool,
}

impl ConfigFileMock {
    fn new(manage_enabled: bool) -> Self {
        Self {
            manage_enabled,
            revision: Mutex::new("rev-1".to_owned()),
            content: Mutex::new("version: 2\nroute: ['MATCH,DIRECT']\n".to_owned()),
            writable: true,
        }
    }
}

#[async_trait::async_trait]
impl Control for ConfigFileMock {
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
    fn config_file_manage_enabled(&self) -> bool {
        self.manage_enabled
    }
    fn get_config_file(
        &self,
    ) -> Result<calibox_webapi::ConfigFileSnapshot, calibox_webapi::ConfigFileError> {
        Ok(calibox_webapi::ConfigFileSnapshot {
            content: self.content.lock().unwrap().clone(),
            revision: self.revision.lock().unwrap().clone(),
            writable: self.writable,
        })
    }
    fn check_config_file(&self, content: String) -> Result<(), calibox_webapi::ConfigFileError> {
        if content.contains("leak-echo") {
            return Err(calibox_webapi::ConfigFileError::BadRequest(
                "invalid YAML configuration at line 4, column 9: api.manage: invalid type: string \"my-secret-echo\", expected a boolean; dns.ns[0] \"https://user:my-url-pw@dns.example.com/my-doh-token?bad=1\"; password=my-kv-secret"
                    .into(),
            ));
        }
        Ok(())
    }
    async fn put_config_file(
        &self,
        req: calibox_webapi::PutConfigFileRequest,
    ) -> Result<calibox_webapi::PutConfigFileResponse, calibox_webapi::ConfigFileError> {
        let mut rev = self.revision.lock().unwrap();
        if *rev != req.revision {
            return Err(calibox_webapi::ConfigFileError::Conflict(
                "configuration file changed on disk; reload before saving".into(),
            ));
        }
        self.check_config_file(req.content.clone())?;
        if req.apply && req.content.contains("fail-reload") {
            return Err(calibox_webapi::ConfigFileError::Internal(
                "reload failed, restored previous configuration file: address in use (secret=my-reload-secret)"
                    .into(),
            ));
        }
        *self.content.lock().unwrap() = req.content;
        *rev = "rev-2".to_owned();
        Ok(calibox_webapi::PutConfigFileResponse {
            revision: rev.clone(),
        })
    }
}

#[tokio::test]
async fn config_file_endpoints_enforce_auth_opt_in_limits_and_redact_errors() {
    let client = Client::builder().timeout(LIMIT).no_proxy().build().unwrap();

    // 1. Secret unset + manage_enabled=true -> still 403 on all three endpoints.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve(listener, None, Arc::new(ConfigFileMock::new(true))));
        for (method, path, body) in [
            (Method::GET, "/config/file", None),
            (
                Method::PUT,
                "/config/file",
                Some(json!({"content": "x", "revision": "rev-1", "apply": false})),
            ),
            (
                Method::POST,
                "/config/file/check",
                Some(json!({"content": "x"})),
            ),
        ] {
            let mut req = client.request(method, format!("http://{addr}{path}"));
            if let Some(b) = body {
                req = req.json(&b);
            }
            let res = req.send().await.unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path} without secret");
        }
        task.abort();
    }

    // 2. Secret set + manage_enabled=false -> 401 without/wrong token, 403 with valid token.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "panel-secret";
        let task = tokio::spawn(serve(
            listener,
            Some(token.to_owned()),
            Arc::new(ConfigFileMock::new(false)),
        ));
        for (method, path, body) in [
            (Method::GET, "/config/file", None),
            (
                Method::PUT,
                "/config/file",
                Some(json!({"content": "x", "revision": "rev-1", "apply": false})),
            ),
            (
                Method::POST,
                "/config/file/check",
                Some(json!({"content": "x"})),
            ),
        ] {
            // No auth -> 401
            let unauth = client
                .request(method.clone(), format!("http://{addr}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

            // Query ?token= on HTTP -> 401
            let query_auth = client
                .request(method.clone(), format!("http://{addr}{path}"))
                .query(&[("token", token)])
                .send()
                .await
                .unwrap();
            assert_eq!(query_auth.status(), StatusCode::UNAUTHORIZED);

            // Valid Bearer auth, but manage=false -> 403
            let mut authed = client
                .request(method, format!("http://{addr}{path}"))
                .bearer_auth(token);
            if let Some(b) = body {
                authed = authed.json(&b);
            }
            let forbidden = authed.send().await.unwrap();
            assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        }
        task.abort();
    }

    // 3. Secret set + manage_enabled=true -> GET, POST check, PUT, 409, redaction, and 413 body limit.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "panel-secret";
        let task = tokio::spawn(serve(
            listener,
            Some(token.to_owned()),
            Arc::new(ConfigFileMock::new(true)),
        ));

        let get_res = client
            .get(format!("http://{addr}/config/file"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        assert_eq!(get_res.headers()["cache-control"], "no-store");
        let snap: Value = get_res.json().await.unwrap();
        assert_eq!(snap["revision"], "rev-1");
        assert_eq!(snap["writable"], true);

        // Check ok -> 204
        let chk_ok = client
            .post(format!("http://{addr}/config/file/check"))
            .bearer_auth(token)
            .json(&json!({"content": "version: 2\nroute: ['MATCH,DIRECT']\n"}))
            .send()
            .await
            .unwrap();
        assert_eq!(chk_ok.status(), StatusCode::NO_CONTENT);

        // Check failure -> 400 with reason, all secrets redacted
        let chk_bad = client
            .post(format!("http://{addr}/config/file/check"))
            .bearer_auth(token)
            .json(&json!({"content": "leak-echo"}))
            .send()
            .await
            .unwrap();
        assert_eq!(chk_bad.status(), StatusCode::BAD_REQUEST);
        let msg = chk_bad.json::<Value>().await.unwrap()["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(msg.contains("line 4, column 9"), "reason lost: {msg}");
        for secret in [
            "my-secret-echo",
            "my-url-pw",
            "my-doh-token",
            "my-kv-secret",
        ] {
            assert!(
                !msg.contains(secret),
                "credential {secret} leaked in 400 message: {msg}"
            );
        }

        // Malformed JSON containing secret must not echo content
        let bad_json = client
            .post(format!("http://{addr}/config/file/check"))
            .bearer_auth(token)
            .body(r#"{"content": "raw-json-secret-token", "extra": 1}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
        let bad_json_msg = bad_json.json::<Value>().await.unwrap()["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(!bad_json_msg.contains("raw-json-secret-token"));
        assert!(bad_json_msg.contains("unknown field extra"));

        // Wrong revision -> 409
        let conflict = client
            .put(format!("http://{addr}/config/file"))
            .bearer_auth(token)
            .json(&json!({"content": "ok", "revision": "stale", "apply": false}))
            .send()
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);

        // Reload failure -> 500 with redacted message
        let reload_fail = client
            .put(format!("http://{addr}/config/file"))
            .bearer_auth(token)
            .json(&json!({"content": "fail-reload", "revision": "rev-1", "apply": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(reload_fail.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let reload_msg = reload_fail.json::<Value>().await.unwrap()["message"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(reload_msg.contains("restored previous configuration file"));
        assert!(!reload_msg.contains("my-reload-secret"));

        // Oversized body (> 2 MiB default Axum limit) -> 413
        let oversized = format!(r#"{{"content":"{}"}}"#, "a".repeat(2 * 1024 * 1024 + 4096));
        let too_large = client
            .post(format!("http://{addr}/config/file/check"))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(oversized)
            .send()
            .await
            .unwrap();
        assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Valid PUT -> 200 with new revision
        let put_ok = client
            .put(format!("http://{addr}/config/file"))
            .bearer_auth(token)
            .json(&json!({"content": "version: 2\nroute: ['MATCH,DIRECT']\n", "revision": "rev-1", "apply": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(put_ok.status(), StatusCode::OK);
        assert_eq!(put_ok.headers()["cache-control"], "no-store");
        assert_eq!(put_ok.json::<Value>().await.unwrap()["revision"], "rev-2");

        task.abort();
    }
}

#[tokio::test]
async fn log_and_memory_websockets_limit_incoming_messages() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;

    let s = Server::start(true).await;
    for path in ["/logs?level=error", "/logs?level=silent", "/memory"] {
        let mut url = reqwest::Url::parse(&format!("ws://{}{path}", s.addr)).unwrap();
        url.query_pairs_mut().append_pair("token", &s.token);
        let (mut ws, _) = connect_async(url.as_str()).await.unwrap();
        // The server may close before it has read all of it.
        let _ = ws.send(Message::Text("x".repeat(70 * 1024).into())).await;
        let closed = timeout(LIMIT, async {
            while let Some(Ok(message)) = ws.next().await {
                if message.is_close() {
                    break;
                }
            }
        });
        assert!(
            closed.await.is_ok(),
            "{path} accepted a message over 64 KiB"
        );
    }
}
