use anyhow::{Context, Result, ensure};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::Mutex,
    time::timeout,
};

static STARTUP: Mutex<()> = Mutex::const_new(());

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

async fn reserve_port() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    Ok(listener.local_addr()?)
}

async fn start_core(
    config_path: &Path,
    socks_addr: SocketAddr,
    controller_addr: SocketAddr,
) -> Result<ChildGuard> {
    let _lock = STARTUP.lock().await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(config_path)
        .kill_on_drop(true)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()? {
            anyhow::bail!("calibox-core exited early with {status}");
        }
        if TcpStream::connect(socks_addr).await.is_ok()
            && TcpStream::connect(controller_addr).await.is_ok()
        {
            return Ok(ChildGuard(Some(child)));
        }
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for calibox-core"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn stop_core(mut guard: ChildGuard) -> Result<()> {
    if let Some(mut child) = guard.0.take() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    Ok(())
}

async fn api_json(
    client: &Client,
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Value>,
    expected_status: u16,
) -> Result<Value> {
    let url = format!("http://{addr}{path}");
    let mut req = client.request(method, url);
    if let Some(payload) = body {
        req = req.json(&payload);
    }
    let resp = req.send().await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    ensure!(
        status == expected_status,
        "{path} returned {status} (expected {expected_status}): {text}"
    );
    if text.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(serde_json::from_str(&text)?)
    }
}

async fn spawn_http_204_server() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Ok(addr)
}

async fn spawn_socks5_forwarder(target: SocketAddr) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[5, 0]).await;

                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                let ok = match req[3] {
                    1 => {
                        let mut rest = [0u8; 6];
                        client.read_exact(&mut rest).await.is_ok()
                    }
                    3 => {
                        let Ok(len) = client.read_u8().await else {
                            return;
                        };
                        let mut rest = vec![0u8; len as usize + 2];
                        client.read_exact(&mut rest).await.is_ok()
                    }
                    4 => {
                        let mut rest = [0u8; 18];
                        client.read_exact(&mut rest).await.is_ok()
                    }
                    _ => false,
                };
                if !ok {
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                if client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn select_db_persists_group_and_dialer_and_respects_opt_in_dbs() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path().join("state");
        let probe_origin = spawn_http_204_server().await?;
        let upstream_a = spawn_socks5_forwarder(probe_origin).await?;
        let upstream_b = spawn_socks5_forwarder(probe_origin).await?;
        let socks_addr = reserve_port().await?;
        let controller_addr = reserve_port().await?;

        let cfg_path = dir.path().join("config.yaml");
        let cfg = json!({
            "config": {
                "data-dir": data_dir,
                "mode": "rule",
                "find-process-mode": "always",
                "persist-runtime-config": false,
                "save-test-history": false
            },
            "api": {
                "listen": controller_addr
            },
            "dns": { "enable": false },
            "sniffer": { "enable": true },
            "inbounds": [
                { "name": "local", "type": "socks5", "listen": socks_addr }
            ],
            "outbounds": [
                { "name": "a", "type": "socks5", "server": "127.0.0.1", "port": upstream_a.port() },
                { "name": "b", "type": "socks5", "server": "127.0.0.1", "port": upstream_b.port() },
                {
                    "name": "edge",
                    "type": "socks5",
                    "server": "127.0.0.1",
                    "port": upstream_a.port(),
                    "dialer-proxy": "pool",
                    "allowed-dialer-group": ["pool"]
                }
            ],
            "groups": [
                { "name": "pool", "type": "dialer", "proxies": ["a", "b"] },
                { "name": "pick", "type": "select", "proxies": ["a", "b"] }
            ],
            "route": [ "MATCH,pick" ]
        });
        std::fs::write(&cfg_path, cfg.to_string())?;

        let client = Client::builder().no_proxy().build()?;

        // Run 1: mutate group selection, dialer override, runtime config, and probe delay.
        let child1 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        api_json(
            &client,
            controller_addr,
            Method::PUT,
            "/proxies/pick",
            Some(json!({ "name": "b" })),
            204,
        )
        .await?;
        api_json(
            &client,
            controller_addr,
            Method::PUT,
            "/dialers/edge",
            Some(json!({ "name": "b" })),
            204,
        )
        .await?;
        api_json(
            &client,
            controller_addr,
            Method::PATCH,
            "/configs",
            Some(json!({ "mode": "direct", "sniffing": false })),
            204,
        )
        .await?;
        let probe_url = format!(
            "/proxies/a/delay?url=http://{probe_origin}/generate_204&timeout=2000&expected=204"
        );
        let delay = api_json(&client, controller_addr, Method::GET, &probe_url, None, 200).await?;
        assert!(delay["delay"].as_u64().context("missing delay")? >= 1);

        assert!(data_dir.join("select.db").is_file());
        assert!(!data_dir.join("config.db").exists());
        assert!(!data_dir.join("history.db").exists());
        stop_core(child1).await?;

        // Run 2: group selection and dialer override survive restart; runtime config and history do not.
        let child2 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        let pick = api_json(
            &client,
            controller_addr,
            Method::GET,
            "/proxies/pick",
            None,
            200,
        )
        .await?;
        assert_eq!(pick["now"], "b");

        let edge = api_json(
            &client,
            controller_addr,
            Method::GET,
            "/dialers/edge",
            None,
            200,
        )
        .await?;
        assert_eq!(edge["override"], "b");
        assert_eq!(edge["now"], "b");

        let configs =
            api_json(&client, controller_addr, Method::GET, "/configs", None, 200).await?;
        assert_eq!(configs["mode"], "rule");
        assert_eq!(configs["sniffing"], true);

        let a_proxy = api_json(
            &client,
            controller_addr,
            Method::GET,
            "/proxies/a",
            None,
            200,
        )
        .await?;
        assert_eq!(a_proxy["history"], json!([]));

        // Clear dialer override and restart again.
        api_json(
            &client,
            controller_addr,
            Method::DELETE,
            "/dialers/edge",
            None,
            204,
        )
        .await?;
        stop_core(child2).await?;

        let child3 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        let edge3 = api_json(
            &client,
            controller_addr,
            Method::GET,
            "/dialers/edge",
            None,
            200,
        )
        .await?;
        assert!(edge3["override"].is_null());
        assert_eq!(edge3["now"], "a");
        stop_core(child3).await?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn opt_in_config_db_and_history_db_persist_across_restart() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path().join("state");
        let probe_origin = spawn_http_204_server().await?;
        let upstream_a = spawn_socks5_forwarder(probe_origin).await?;
        let socks_addr = reserve_port().await?;
        let controller_addr = reserve_port().await?;

        let cfg_path = dir.path().join("config.yaml");
        let cfg = json!({
            "config": {
                "data-dir": data_dir,
                "mode": "rule",
                "find-process-mode": "always",
                "persist-runtime-config": true,
                "save-test-history": true
            },
            "api": {
                "listen": controller_addr
            },
            "dns": { "enable": false },
            "sniffer": { "enable": true },
            "inbounds": [
                { "name": "local", "type": "socks5", "listen": socks_addr }
            ],
            "outbounds": [
                { "name": "a", "type": "socks5", "server": "127.0.0.1", "port": upstream_a.port() }
            ],
            "route": [ "MATCH,a" ]
        });
        std::fs::write(&cfg_path, cfg.to_string())?;

        let client = Client::builder().no_proxy().build()?;
        let child1 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        api_json(
            &client,
            controller_addr,
            Method::PATCH,
            "/configs",
            Some(json!({ "mode": "global", "find-process-mode": "strict", "sniffing": false })),
            204,
        )
        .await?;
        let probe_url = format!(
            "/proxies/a/delay?url=http://{probe_origin}/generate_204&timeout=2000&expected=204"
        );
        let delay = api_json(&client, controller_addr, Method::GET, &probe_url, None, 200).await?;
        let recorded_delay = delay["delay"].as_u64().context("missing delay")?;
        assert!(recorded_delay >= 1);
        assert!(data_dir.join("config.db").is_file());
        assert!(data_dir.join("history.db").is_file());
        stop_core(child1).await?;

        let child2 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        let configs =
            api_json(&client, controller_addr, Method::GET, "/configs", None, 200).await?;
        assert_eq!(configs["mode"], "global");
        assert_eq!(configs["find-process-mode"], "strict");
        assert_eq!(configs["sniffing"], false);

        let a_proxy = api_json(
            &client,
            controller_addr,
            Method::GET,
            "/proxies/a",
            None,
            200,
        )
        .await?;
        let history = a_proxy["history"].as_array().context("history not array")?;
        assert_eq!(history.len(), 1);
        assert_eq!(history[0]["delay"], recorded_delay);
        assert_eq!(a_proxy["alive"], true);
        stop_core(child2).await?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn migrates_legacy_selections_json_into_select_db() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path().join("state");
        std::fs::create_dir_all(&data_dir)?;
        std::fs::write(data_dir.join("selections.json"), r#"{"pick":"b"}"#)?;

        let ui_dir = dir.path().join("dashboard");
        std::fs::create_dir_all(&ui_dir)?;
        std::fs::write(ui_dir.join("index.html"), b"<html>calibox-ui</html>")?;
        let secret = "api-test-secret";

        let socks_addr = reserve_port().await?;
        let controller_addr = reserve_port().await?;
        let cfg_path = dir.path().join("config.yaml");
        let cfg = json!({
            "config": {
                "data-dir": data_dir
            },
            "api": {
                "listen": controller_addr,
                "secret": secret,
                "ui": "./dashboard"
            },
            "dns": { "enable": false },
            "inbounds": [
                { "name": "local", "type": "socks5", "listen": socks_addr }
            ],
            "groups": [
                { "name": "pick", "type": "select", "proxies": ["DIRECT", "b"] }
            ],
            "outbounds": [
                { "name": "b", "type": "socks5", "server": "127.0.0.1", "port": 19999 }
            ],
            "route": [ "MATCH,pick" ]
        });
        std::fs::write(&cfg_path, cfg.to_string())?;

        let client = Client::builder().no_proxy().build()?;
        let child = start_core(&cfg_path, socks_addr, controller_addr).await?;
        let ui_resp = client
            .get(format!("http://{controller_addr}/ui/"))
            .send()
            .await?;
        assert_eq!(ui_resp.status().as_u16(), 200);
        assert_eq!(ui_resp.text().await?, "<html>calibox-ui</html>");

        let unauth = client
            .get(format!("http://{controller_addr}/proxies/pick"))
            .send()
            .await?;
        assert_eq!(unauth.status().as_u16(), 401);

        let pick_resp = client
            .get(format!("http://{controller_addr}/proxies/pick"))
            .bearer_auth(secret)
            .send()
            .await?;
        assert_eq!(pick_resp.status().as_u16(), 200);
        let pick: Value = pick_resp.json().await?;
        assert_eq!(pick["now"], "b");
        assert!(data_dir.join("select.db").is_file());
        stop_core(child).await?;
        Ok(())
    })
    .await?
}
