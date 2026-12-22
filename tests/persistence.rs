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
        req = req
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&payload)?);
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
                "enable-persist-runtime-config": false,
                "enable-save-test-history": false
            },
            "api": {
                "enable": true,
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
                "enable-persist-runtime-config": true,
                "enable-save-test-history": true
            },
            "api": {
                "enable": true,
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
            Some(json!({
                "mode": "global",
                "find-process-mode": "strict",
                "sniffing": false,
                "dns": {
                    "prefer": "ipv4",
                    "ipv6": true,
                    "cache": { "algorithm": "lfu" },
                    "fake-ip": { "mode": "sequential" }
                },
                "tun": {
                    "stack": "smoltcp",
                    "mtu": 1400,
                    "forward-icmp": "proxy"
                }
            })),
            204,
        )
        .await?;
        let live_configs =
            api_json(&client, controller_addr, Method::GET, "/configs", None, 200).await?;
        assert_eq!(live_configs["dns"]["prefer"], "ipv4");
        assert_eq!(live_configs["dns"]["ipv6"], true);
        assert_eq!(live_configs["dns"]["cache"]["algorithm"], "lfu");
        assert_eq!(live_configs["dns"]["fake-ip"]["mode"], "sequential");
        assert_eq!(live_configs["tun"]["stack"], "smoltcp");
        assert_eq!(live_configs["tun"]["mtu"], 1400);
        assert_eq!(live_configs["tun"]["forward-icmp"], "proxy");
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
        assert_eq!(configs["dns"]["prefer"], "ipv4");
        assert_eq!(configs["dns"]["ipv6"], true);
        assert_eq!(configs["dns"]["cache"]["algorithm"], "lfu");
        assert_eq!(configs["dns"]["fake-ip"]["mode"], "sequential");
        assert_eq!(configs["tun"]["stack"], "smoltcp");
        assert_eq!(configs["tun"]["mtu"], 1400);
        assert_eq!(configs["tun"]["forward-icmp"], "proxy");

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
                "enable": true,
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
        let pick: Value = serde_json::from_str(&pick_resp.text().await?)?;
        assert_eq!(pick["now"], "b");
        assert!(data_dir.join("select.db").is_file());
        stop_core(child).await?;
        Ok(())
    })
    .await?
}

async fn stop_core_graceful(mut guard: ChildGuard) -> Result<()> {
    if let Some(mut child) = guard.0.take() {
        if let Some(pid) = child.id() {
            // SAFETY: sending SIGTERM to our live child PID triggers graceful shutdown.
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
        let _ = timeout(Duration::from_secs(5), child.wait()).await?;
    }
    Ok(())
}

async fn send_socks5_http_request(
    socks_addr: SocketAddr,
    auth: Option<(&str, &str)>,
    host: &str,
    port: u16,
) -> Result<()> {
    let mut sock = TcpStream::connect(socks_addr).await?;
    if let Some((user, pass)) = auth {
        sock.write_all(&[5, 1, 2]).await?;
        let mut method = [0u8; 2];
        sock.read_exact(&mut method).await?;
        ensure!(method == [5, 2], "expected user/pass auth");
        let mut frame = Vec::with_capacity(3 + user.len() + pass.len());
        frame.push(1);
        frame.push(user.len() as u8);
        frame.extend_from_slice(user.as_bytes());
        frame.push(pass.len() as u8);
        frame.extend_from_slice(pass.as_bytes());
        sock.write_all(&frame).await?;
        let mut auth_res = [0u8; 2];
        sock.read_exact(&mut auth_res).await?;
        ensure!(auth_res == [1, 0], "socks5 auth failed");
    } else {
        sock.write_all(&[5, 1, 0]).await?;
        let mut method = [0u8; 2];
        sock.read_exact(&mut method).await?;
        ensure!(method == [5, 0], "expected no-auth");
    }

    let host_bytes = host.as_bytes();
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[5, 1, 0, 3, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    sock.write_all(&req).await?;
    let mut rep = [0u8; 10];
    sock.read_exact(&mut rep).await?;
    ensure!(rep[1] == 0, "socks5 connect failed: {}", rep[1]);

    sock.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: stat.example\r\nConnection: close\r\n\r\n")
        .await?;
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).await?;
    ensure!(!resp.is_empty(), "empty HTTP response");
    Ok(())
}

#[tokio::test]
async fn stat_db_persists_traffic_across_restart_and_honors_selective_switches() -> Result<()> {
    timeout(Duration::from_secs(25), async {
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path().join("state");
        let origin = spawn_http_204_server().await?;
        let upstream = spawn_socks5_forwarder(origin).await?;
        let socks_addr = reserve_port().await?;
        let controller_addr = reserve_port().await?;

        let cfg_path = dir.path().join("config.yaml");
        let cfg = json!({
            "config": {
                "data-dir": data_dir,
                "mode": "rule",
                "find-process-mode": "always",
                "enable-persist-runtime-config": true
            },
            "api": {
                "enable": true,
                "listen": controller_addr
            },
            "stats": {
                "persist": true,
                "users": true,
                "connections": true,
                "apps": true
            },
            "users": [
                { "name": "alice", "short-password": "secret" }
            ],
            "dns": { "enable": false },
            "sniffer": { "enable": false },
            "inbounds": [
                {
                    "name": "auth-socks",
                    "type": "socks5",
                    "listen": socks_addr,
                    "users": [
                        { "user": "alice" }
                    ]
                }
            ],
            "outbounds": [
                { "name": "edge", "type": "socks5", "server": "127.0.0.1", "port": upstream.port() }
            ],
            "route": [ "MATCH,edge" ]
        });
        std::fs::write(&cfg_path, cfg.to_string())?;

        let client = Client::builder().no_proxy().build()?;
        let child1 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        send_socks5_http_request(
            socks_addr,
            Some(("alice", "secret")),
            "stat.example",
            origin.port(),
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(60)).await;

        let stats1 = api_json(&client, controller_addr, Method::GET, "/stats", None, 200).await?;
        let up1 = stats1["uploadTotal"].as_u64().unwrap_or(0);
        let down1 = stats1["downloadTotal"].as_u64().unwrap_or(0);
        assert!(up1 > 0 && down1 > 0, "expected traffic in run 1: {stats1}");
        assert_eq!(stats1["users"][0]["key"], "alice");
        assert_eq!(stats1["domains"][0]["key"], "stat.example");
        assert_eq!(stats1["outbounds"][0]["key"], "edge");

        // Graceful SIGTERM flushes stat.db synchronously on retire.
        stop_core_graceful(child1).await?;
        assert!(data_dir.join("stat.db").is_file());

        // Run 2: verify stat.db restored 100% of traffic & user stats, then disable all metering switches.
        let child2 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        let stats2 = api_json(&client, controller_addr, Method::GET, "/stats", None, 200).await?;
        assert_eq!(stats2["uploadTotal"].as_u64(), Some(up1));
        assert_eq!(stats2["downloadTotal"].as_u64(), Some(down1));
        assert_eq!(stats2["users"][0]["key"], "alice");
        assert_eq!(stats2["users"][0]["upload"].as_u64(), Some(up1));
        let users2 = api_json(&client, controller_addr, Method::GET, "/users", None, 200).await?;
        assert_eq!(users2["users"]["alice"]["upload"].as_u64(), Some(up1));
        assert_eq!(users2["users"]["alice"]["download"].as_u64(), Some(down1));

        // Turn off connections, apps, and users via PATCH /configs (function-pointer hot swap).
        api_json(
            &client,
            controller_addr,
            Method::PATCH,
            "/configs",
            Some(json!({
                "stats": {
                    "connections": false,
                    "apps": false,
                    "users": false
                }
            })),
            204,
        )
        .await?;
        let configs2 =
            api_json(&client, controller_addr, Method::GET, "/configs", None, 200).await?;
        assert_eq!(
            configs2["stats"],
            json!({
                "persist": true,
                "users": false,
                "connections": false,
                "apps": false
            })
        );

        // Send another request while all metering dimensions are disabled -> counters stay untouched!
        send_socks5_http_request(
            socks_addr,
            Some(("alice", "secret")),
            "untracked.example",
            origin.port(),
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let stats_after_off =
            api_json(&client, controller_addr, Method::GET, "/stats", None, 200).await?;
        assert_eq!(stats_after_off["uploadTotal"].as_u64(), Some(up1));
        assert_eq!(stats_after_off["downloadTotal"].as_u64(), Some(down1));
        assert!(
            !stats_after_off["domains"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["key"] == "untracked.example")
        );

        // DELETE /stats clears both memory and stat.db across restarts.
        api_json(&client, controller_addr, Method::DELETE, "/stats", None, 204).await?;
        stop_core_graceful(child2).await?;

        let child3 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        let stats3 = api_json(&client, controller_addr, Method::GET, "/stats", None, 200).await?;
        assert_eq!(stats3["uploadTotal"].as_u64(), Some(0));
        assert_eq!(stats3["downloadTotal"].as_u64(), Some(0));
        assert_eq!(stats3["config"]["connections"], false);
        assert_eq!(stats3["config"]["apps"], false);
        assert_eq!(stats3["config"]["users"], false);
        stop_core_graceful(child3).await?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn dynamic_persist_toggle_and_overrides_management_work_across_restarts() -> Result<()> {
    timeout(Duration::from_secs(25), async {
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
                "log-level": "info",
                "find-process-mode": "always",
                "enable-persist-runtime-config": false,
                "enable-unified-delay": false
            },
            "api": {
                "enable": true,
                "listen": controller_addr
            },
            "dns": {
                "enable": false,
                "mode": "fake-ip",
                "prefer": "default",
                "enable-ipv6": false,
                "ns": ["udp://1.1.1.1"]
            },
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

        // Initially disabled; GET /configs/overrides must not create config.db on disk.
        let initial_cfg =
            api_json(&client, controller_addr, Method::GET, "/configs", None, 200).await?;
        assert_eq!(initial_cfg["persist-runtime-config"], json!(false));
        assert_eq!(initial_cfg["persisted-overrides-count"], json!(0));

        let initial_ov = api_json(
            &client,
            controller_addr,
            Method::GET,
            "/configs/overrides",
            None,
            200,
        )
        .await?;
        assert_eq!(initial_ov["persist_enabled"], json!(false));
        assert_eq!(initial_ov["count"], json!(0));
        assert!(!data_dir.join("config.db").exists());

        // Mutate mode & dns.prefer in memory first, then enable persist-runtime-config dynamically!
        api_json(
            &client,
            controller_addr,
            Method::PATCH,
            "/configs",
            Some(json!({
                "mode": "global",
                "sniffing": false,
                "dns": { "prefer": "ipv4", "ipv6": true }
            })),
            204,
        )
        .await?;
        assert!(!data_dir.join("config.db").exists());

        api_json(
            &client,
            controller_addr,
            Method::PATCH,
            "/configs",
            Some(json!({ "persist-runtime-config": true })),
            204,
        )
        .await?;
        assert!(data_dir.join("config.db").is_file());

        let ov = api_json(
            &client,
            controller_addr,
            Method::GET,
            "/configs/overrides",
            None,
            200,
        )
        .await?;
        assert_eq!(ov["persist_enabled"], json!(true));
        assert_eq!(ov["count"], json!(4));

        stop_core(child1).await?;

        // Restart even though YAML still says enable-persist-runtime-config: false!
        let child2 = start_core(&cfg_path, socks_addr, controller_addr).await?;
        let cfg2 = api_json(&client, controller_addr, Method::GET, "/configs", None, 200).await?;
        assert_eq!(cfg2["persist-runtime-config"], json!(true));
        assert_eq!(cfg2["persisted-overrides-count"], json!(4));
        assert_eq!(cfg2["mode"], json!("global"));
        assert_eq!(cfg2["sniffing"], json!(false));
        assert_eq!(cfg2["dns"]["prefer"], json!("ipv4"));
        assert_eq!(cfg2["dns"]["ipv6"], json!(true));

        // Reset a single nested key (dns.prefer) live without touching dns.ipv6!
        let after_del_one = api_json(
            &client,
            controller_addr,
            Method::DELETE,
            "/configs/overrides/dns.prefer",
            None,
            200,
        )
        .await?;
        assert_eq!(after_del_one["count"], json!(3));

        let cfg_after_one =
            api_json(&client, controller_addr, Method::GET, "/configs", None, 200).await?;
        assert_eq!(cfg_after_one["dns"]["prefer"], json!("default"));
        assert_eq!(cfg_after_one["dns"]["ipv6"], json!(true));

        // Clear all remaining overrides live; persistence toggle remains true, values revert to YAML.
        let after_clear = api_json(
            &client,
            controller_addr,
            Method::DELETE,
            "/configs/overrides",
            None,
            200,
        )
        .await?;
        assert_eq!(after_clear["persist_enabled"], json!(true));
        assert_eq!(after_clear["count"], json!(0));

        let cfg_after_clear =
            api_json(&client, controller_addr, Method::GET, "/configs", None, 200).await?;
        assert_eq!(cfg_after_clear["persist-runtime-config"], json!(true));
        assert_eq!(cfg_after_clear["persisted-overrides-count"], json!(0));
        assert_eq!(cfg_after_clear["mode"], json!("rule"));
        assert_eq!(cfg_after_clear["sniffing"], json!(true));
        assert_eq!(cfg_after_clear["dns"]["ipv6"], json!(false));

        stop_core(child2).await?;
        Ok(())
    })
    .await?
}

/// `127.0.0.2` reaches a wildcard listener but not one bound to `127.0.0.1`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn allow_lan_rebinds_local_proxies_and_survives_restart() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        let proxy_addr = reserve_port().await?;
        let server_addr = reserve_port().await?;
        let controller_addr = reserve_port().await?;
        let cfg_path = dir.path().join("config.yaml");
        let cfg = json!({
            "config": {
                "data-dir": dir.path().join("data"),
                "enable-persist-runtime-config": true
            },
            "api": { "enable": true, "listen": controller_addr },
            "dns": { "enable": false },
            "inbounds": [
                { "name": "local", "type": "mixed", "listen": proxy_addr },
                {
                    "name": "server", "type": "ss", "listen": server_addr,
                    "cipher": "aes-128-gcm", "password": "test"
                }
            ],
            "route": ["MATCH,DIRECT"]
        });
        std::fs::write(&cfg_path, cfg.to_string())?;
        let client = Client::builder().no_proxy().build()?;
        let other = |addr: SocketAddr| SocketAddr::from(([127, 0, 0, 2], addr.port()));
        let reachable = |addr: SocketAddr| async move { TcpStream::connect(addr).await.is_ok() };
        let configs = "/configs";

        let child = start_core(&cfg_path, proxy_addr, controller_addr).await?;
        let state = api_json(&client, controller_addr, Method::GET, configs, None, 200).await?;
        assert_eq!(state["allow-lan"], false);
        assert!(!reachable(other(proxy_addr)).await);

        let invalid = Some(json!({ "allow-lan": "yes" }));
        api_json(
            &client,
            controller_addr,
            Method::PATCH,
            configs,
            invalid,
            400,
        )
        .await?;

        let enable = Some(json!({ "allow-lan": true }));
        api_json(
            &client,
            controller_addr,
            Method::PATCH,
            configs,
            enable,
            204,
        )
        .await?;
        let state = api_json(&client, controller_addr, Method::GET, configs, None, 200).await?;
        assert_eq!(state["allow-lan"], true);
        assert!(reachable(other(proxy_addr)).await);
        assert!(reachable(proxy_addr).await);
        assert!(
            !reachable(other(server_addr)).await,
            "server inbound must not move"
        );
        stop_core(child).await?;

        let child = start_core(&cfg_path, proxy_addr, controller_addr).await?;
        assert!(reachable(other(proxy_addr)).await);
        let path = "/configs/overrides";
        let list = api_json(&client, controller_addr, Method::GET, path, None, 200).await?;
        assert_eq!(list["items"][0]["key"], "allow-lan");
        assert_eq!(list["items"][0]["value"], true);
        assert_eq!(list["items"][0]["base_value"], false);

        // A YAML reload keeps the override; resetting it returns to the configured address.
        let reload = Some(json!({ "path": "", "payload": "" }));
        api_json(&client, controller_addr, Method::PUT, configs, reload, 204).await?;
        assert!(reachable(other(proxy_addr)).await);
        let path = "/configs/overrides/allow-lan";
        api_json(&client, controller_addr, Method::DELETE, path, None, 200).await?;
        assert!(!reachable(other(proxy_addr)).await);
        assert!(reachable(proxy_addr).await);
        stop_core(child).await
    })
    .await?
}
