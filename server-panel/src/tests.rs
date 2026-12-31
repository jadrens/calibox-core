use std::{fs, os::unix::fs::PermissionsExt, sync::Once};

use futures_util::{SinkExt, StreamExt};
use reqwest::Client;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};

use super::*;

const PASSWORD: &str = "correct horse";

/// Stand-ins for the programs that the panel runs. The service name is the directory of a test.
fn programs() -> PathBuf {
    static ONCE: Once = Once::new();
    let dir = std::env::temp_dir().join(format!("calibox-panel-test-{}", std::process::id()));
    ONCE.call_once(|| {
        fs::create_dir_all(&dir).unwrap();
        for (name, script) in [
            (
                "systemctl",
                r#"for dir; do :; done
echo "$1" >> "$dir/calls"
case $1 in
  show) echo "ActiveState=$(cat "$dir/state")"; echo UnitFileState=enabled ;;
  stop) echo inactive > "$dir/state" ;;
  start | restart)
    if grep -q broken "$dir/config.yaml"; then echo failed > "$dir/state"; echo "Job failed." >&2; exit 1; fi
    echo active > "$dir/state" ;;
esac"#,
            ),
            (
                "journalctl",
                r#"echo '{"__CURSOR":"c1","MESSAGE":"Error: Address in use","PRIORITY":"6","__REALTIME_TIMESTAMP":"5"}'"#,
            ),
            (
                "calibox-core",
                r#"if [ "$1" = -V ]; then echo "calibox-core 9.9"; exit; fi
if grep -q invalid "$3"; then echo "Error: $3: unknown field" >&2; exit 1; fi"#,
            ),
        ] {
            let path = dir.join(name);
            fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap());
        // SAFETY: every test comes here first and waits for this one to finish.
        unsafe { std::env::set_var("PATH", path) };
    });
    dir
}

fn free() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

struct Test {
    dir: tempfile::TempDir,
    address: SocketAddr,
    client: Client,
}

impl Test {
    async fn start(config: &str) -> Self {
        let programs = programs();
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("config.yaml"), config).unwrap();
        fs::write(dir.path().join("state"), "active").unwrap();
        let address = free();
        let mut settings = Settings::new(address, PASSWORD).unwrap();
        settings.core = programs.join("calibox-core");
        settings.config = dir.path().join("config.yaml");
        settings.service = dir.path().to_str().unwrap().to_owned();
        let path = dir.path().join("panel.yaml");
        settings.save(&path).unwrap();
        tokio::spawn(run(path));
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(HEADER, HeaderValue::from_static("1"));
        let client = Client::builder()
            .default_headers(headers)
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .build()
            .unwrap();
        while tokio::net::TcpStream::connect(address).await.is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Self {
            dir,
            address,
            client,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    /// The cookie of a new session.
    async fn login(&self, base: &str, password: &str) -> Result<String, StatusCode> {
        let response = self
            .client
            .post(format!("{base}/api/login"))
            .json(&json!({ "password": password }))
            .send()
            .await
            .unwrap();
        match response.headers().get("set-cookie") {
            Some(cookie) => Ok(cookie
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()),
            None => Err(response.status()),
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        cookie: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let response = self
            .client
            .request(method, self.url(path))
            .header("cookie", cookie)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    fn file(&self, name: &str) -> String {
        fs::read_to_string(self.dir.path().join(name)).unwrap()
    }
}

#[tokio::test]
async fn only_a_signed_in_browser_on_the_panel_gets_in() {
    let test = Test::start("a: 1\n").await;
    let base = test.url("");
    for path in [
        "/api/status",
        "/api/config",
        "/api/logs",
        "/api/settings",
        "/core/version",
    ] {
        let (status, _) = test
            .send(Method::GET, path, "calibox-panel=x", json!({}))
            .await;
        assert_eq!(status, 401, "{path}");
    }
    assert_eq!(
        test.login(&base, "wrong").await,
        Err(StatusCode::UNAUTHORIZED)
    );
    // A form of another site cannot add the header.
    let form = Client::builder().no_proxy().build().unwrap();
    let response = form.post(test.url("/api/logout")).send().await.unwrap();
    assert_eq!(response.status(), 403);

    let cookie = test.login(&base, PASSWORD).await.unwrap();
    let (status, body) = test
        .send(Method::GET, "/api/status", &cookie, json!({}))
        .await;
    assert_eq!(status, 200);
    assert_eq!(body["core"], "calibox-core 9.9");
    assert_eq!(
        body["service"],
        json!({ "state": "active", "enabled": true })
    );
    test.send(Method::POST, "/api/logout", &cookie, json!({}))
        .await;
    let (status, _) = test
        .send(Method::GET, "/api/status", &cookie, json!({}))
        .await;
    assert_eq!(status, 401);

    for _ in 0..10 {
        assert_eq!(
            test.login(&base, "wrong").await,
            Err(StatusCode::UNAUTHORIZED)
        );
    }
    assert_eq!(
        test.login(&base, PASSWORD).await,
        Err(StatusCode::TOO_MANY_REQUESTS)
    );
}

#[tokio::test]
async fn a_configuration_that_does_not_start_is_undone() {
    let test = Test::start("a: 1\n").await;
    let cookie = test.login(&test.url(""), PASSWORD).await.unwrap();
    let put = |content: &str, revision: &Value, apply: bool| {
        let body = json!({ "content": content, "revision": revision, "apply": apply });
        test.send(Method::PUT, "/api/config", &cookie, body)
    };
    let (_, first) = test
        .send(Method::GET, "/api/config", &cookie, json!({}))
        .await;
    assert_eq!(first["content"], "a: 1\n");
    let old = &first["revision"];

    let (status, body) = put("invalid\n", old, true).await;
    assert_eq!(
        (status.as_u16(), &body["message"]),
        (400, &json!("config.yaml: unknown field"))
    );
    let (status, _) = put("a: 2\n", &json!("0"), true).await;
    assert_eq!(status, 409);

    let (status, body) = put("broken\n", old, true).await;
    assert_eq!(status, 500);
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("old configuration is back"), "{message}");
    assert!(message.contains("Address in use"), "{message}");
    assert_eq!(test.file("config.yaml"), "a: 1\n");
    assert_eq!(test.file("state"), "active\n");

    let before = test.file("calls").matches("restart").count();
    let (status, body) = put("a: 2\n", old, false).await;
    assert_eq!(status, 200);
    assert_eq!(test.file("calls").matches("restart").count(), before);
    let (status, _) = put("a: 3\n", &body["revision"], true).await;
    assert_eq!(status, 200);
    assert_eq!(test.file("calls").matches("restart").count(), before + 1);
    assert_eq!(test.file("config.yaml"), "a: 3\n");
    assert_eq!(test.file("config.yaml.bak"), "a: 2\n");
    let names = fs::read_dir(test.dir.path()).unwrap();
    assert!(
        !names
            .flatten()
            .any(|f| f.file_name().to_string_lossy().contains("check"))
    );
}

#[tokio::test]
async fn the_panel_moves_to_an_address_only_if_it_works() {
    let test = Test::start("a: 1\n").await;
    let cookie = test.login(&test.url(""), PASSWORD).await.unwrap();
    let put = |listen: String, password: &str, new: Option<&str>| {
        let body = json!({ "listen": listen, "password": password, "new-password": new });
        test.send(Method::PUT, "/api/settings", &cookie, body)
    };
    let saved = test.file("panel.yaml");
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (status, _) = put(taken.local_addr().unwrap().to_string(), PASSWORD, None).await;
    assert_eq!(status, 400);
    let (status, _) = put(free().to_string(), "wrong password", None).await;
    assert_eq!(status, 403);
    let (status, _) = put(free().to_string(), PASSWORD, Some("short")).await;
    assert_eq!(status, 400);
    assert_eq!(test.file("panel.yaml"), saved);

    // The same port, but for all machines, so with TLS.
    let port = test.address.port();
    let (status, body) = put(
        format!("0.0.0.0:{port}"),
        PASSWORD,
        Some("another password"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["url"], format!("https://0.0.0.0:{port}/"));
    let base = format!("https://127.0.0.1:{port}");
    let mode = fs::metadata(test.dir.path().join("panel.pem"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        test.login(&base, PASSWORD).await,
        Err(StatusCode::UNAUTHORIZED)
    );
    let new = test.login(&base, "another password").await.unwrap();
    let status = |cookie: String| {
        let request = test
            .client
            .get(format!("{base}/api/status"))
            .header("cookie", cookie);
        async { request.send().await.unwrap().status() }
    };
    assert_eq!(status(cookie.clone()).await, 401);
    assert_eq!(status(new).await, 200);
}

/// Answers one request like the core, and returns its head.
async fn answer(core: &TcpListener, status: &str) -> String {
    let (mut stream, _) = core.accept().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let reply = format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\n{{}}");
    stream.write_all(reply.as_bytes()).await.unwrap();
    String::from_utf8(head).unwrap().to_lowercase()
}

#[tokio::test]
async fn the_core_gets_its_secret_from_the_panel() {
    let core = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = core.local_addr().unwrap();
    let config = format!("api: {{ enable: true, listen: '{address}', secret: s3cret }}\n");
    let test = Test::start(&config).await;
    let cookie = test.login(&test.url(""), PASSWORD).await.unwrap();

    let get = || {
        let path = "/core/connections/a%2Fb?x=1";
        test.send(Method::GET, path, &cookie, Value::Null)
    };
    let (head, (status, _)) = tokio::join!(answer(&core, "200 OK"), get());
    assert_eq!(status, 200);
    assert!(head.starts_with("get /connections/a%2fb?x=1 "), "{head}");
    assert!(head.contains("authorization: bearer s3cret"), "{head}");
    assert!(!head.contains("cookie"), "{head}");
    // Another secret in the core does not end the session of the browser.
    let (_, (status, _)) = tokio::join!(answer(&core, "401 Unauthorized"), get());
    assert_eq!(status, 502);

    let connect = |origin: String| {
        let mut request = format!("ws://{}/core/traffic", test.address)
            .into_client_request()
            .unwrap();
        let headers = request.headers_mut();
        headers.insert("cookie", cookie.parse().unwrap());
        headers.insert("origin", origin.parse().unwrap());
        tokio_tungstenite::connect_async(request)
    };
    let foreign = connect("http://127.0.0.1:1".into()).await.unwrap_err();
    assert!(matches!(foreign, tungstenite::Error::Http(r) if r.status() == 403));
    let echo = async {
        let (stream, _) = core.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let message = socket.next().await.unwrap().unwrap();
        socket.send(message).await.unwrap();
        socket
    };
    let browser = async {
        let (mut socket, _) = connect(format!("http://{}", test.address)).await.unwrap();
        socket.send("hello".into()).await.unwrap();
        socket.next().await.unwrap().unwrap()
    };
    let (_core, message) = tokio::join!(echo, browser);
    assert_eq!(message.to_text().unwrap(), "hello");
}
