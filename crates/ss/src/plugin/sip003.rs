use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener},
    process::Stdio,
    sync::Mutex,
    time::Duration,
};

use anyhow::{Result, anyhow};
use tokio::{
    net::TcpStream,
    process::{Child, Command},
    time::{Instant, sleep},
};

const STARTUP_WAIT: Duration = Duration::from_secs(3);

struct RespawnConfig {
    program: String,
    remote_host: String,
    remote_port: u16,
    opts: Option<String>,
}

/// Running SIP003 external plugin process. Killed automatically on drop.
pub(crate) struct Sip003Process {
    local_addr: SocketAddr,
    child: Mutex<Option<Child>>,
    respawn: Option<RespawnConfig>,
}

impl Drop for Sip003Process {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.start_kill();
        }
    }
}

impl Sip003Process {
    /// Start a SIP003 client-side plugin. The plugin listens on `local_addr` and connects to `remote_host:remote_port`.
    pub(crate) fn spawn_client(
        program: &str,
        remote_host: &str,
        remote_port: u16,
        opts: Option<&str>,
    ) -> Result<Self> {
        let local_addr = reserve_loopback_port()?;
        let child = spawn_process(program, remote_host, remote_port, local_addr, opts)?;
        Ok(Self {
            local_addr,
            child: Mutex::new(Some(child)),
            respawn: Some(RespawnConfig {
                program: program.to_owned(),
                remote_host: remote_host.to_owned(),
                remote_port,
                opts: opts.map(str::to_owned),
            }),
        })
    }

    /// Start a SIP003 server-side plugin. The plugin listens on `listen` and forwards to `local_addr`.
    pub(crate) fn spawn_server(
        program: &str,
        listen: SocketAddr,
        local_addr: SocketAddr,
        opts: Option<&str>,
    ) -> Result<Self> {
        let child = spawn_process(
            program,
            &listen.ip().to_string(),
            listen.port(),
            local_addr,
            opts,
        )?;
        Ok(Self {
            local_addr,
            child: Mutex::new(Some(child)),
            respawn: None,
        })
    }

    fn respawn_if_exited(&self) -> Result<Option<std::process::ExitStatus>> {
        let Ok(mut guard) = self.child.lock() else {
            return Ok(None);
        };
        let exited = match guard.as_mut() {
            Some(child) => child.try_wait().ok().flatten(),
            None => None,
        };
        if let Some(status) = exited {
            if let Some(cfg) = &self.respawn {
                tracing::warn!(
                    program = %cfg.program,
                    %status,
                    "SIP003 client plugin exited, respawning"
                );
                let fresh = spawn_process(
                    &cfg.program,
                    &cfg.remote_host,
                    cfg.remote_port,
                    self.local_addr,
                    cfg.opts.as_deref(),
                )?;
                *guard = Some(fresh);
                return Ok(Some(status));
            }
            return Err(anyhow!("SIP003 plugin exited prematurely with {status}"));
        }
        Ok(None)
    }

    pub(crate) async fn connect_local(&self) -> Result<TcpStream> {
        let mut respawned = self.respawn_if_exited()?.is_some();
        let deadline = Instant::now() + STARTUP_WAIT;
        loop {
            match TcpStream::connect(self.local_addr).await {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    if !respawned && self.respawn_if_exited()?.is_some() {
                        respawned = true;
                    } else if respawned
                        && let Ok(mut guard) = self.child.lock()
                        && let Some(child) = guard.as_mut()
                        && let Ok(Some(status)) = child.try_wait()
                    {
                        return Err(anyhow!("SIP003 plugin exited prematurely with {status}"));
                    }
                    if Instant::now() >= deadline {
                        return Err(anyhow!(
                            "failed to connect to SIP003 plugin at {}: {err}",
                            self.local_addr
                        ));
                    }
                    sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }
}

fn spawn_process(
    program: &str,
    remote_host: &str,
    remote_port: u16,
    local_addr: SocketAddr,
    opts: Option<&str>,
) -> Result<Child> {
    let mut cmd = Command::new(program);
    cmd.env("SS_REMOTE_HOST", remote_host)
        .env("SS_REMOTE_PORT", remote_port.to_string())
        .env("SS_LOCAL_HOST", local_addr.ip().to_string())
        .env("SS_LOCAL_PORT", local_addr.port().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(opts) = opts
        && !opts.is_empty()
    {
        cmd.env("SS_PLUGIN_OPTIONS", opts);
    }
    cmd.spawn()
        .map_err(|e| anyhow!("failed to launch SIP003 plugin '{program}': {e}"))
}

fn reserve_loopback_port() -> Result<SocketAddr> {
    let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?)
}
