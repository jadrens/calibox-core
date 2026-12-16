mod accounting;
mod delay;
mod dialer;
mod engine;
mod fullcone;
mod platform;
mod reload;
mod sniff;
mod stats;
mod upgrade;
use anyhow::{Context, Result, ensure};
use calibox_config::Config;
use calibox_inbound::Listener;
use platform::Platform;
use std::sync::Arc;
use tokio::{net::TcpListener, task::JoinSet};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod vpn;

pub async fn run_cli(path: &std::path::Path, check: bool) -> Result<()> {
    let cfg = Config::load(path)?;
    #[cfg(target_os = "android")]
    {
        ensure!(
            cfg.proxy.tun.is_none(),
            "Android TUN requires a VpnService host"
        );
        ensure!(
            cfg.proxy.system_proxy.is_none(),
            "system proxy is unavailable in the Android CLI"
        );
    }
    if let Some(tun) = &cfg.proxy.tun
        && (tun.options.auto_route || tun.options.auto_redirect)
    {
        calibox_transport::net::set_routing_mark(tun.options.routing_mark)?;
    }
    run(path, cfg, Arc::new(platform::Native), check, None).await
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct VpnFds {
    tun: std::os::fd::OwnedFd,
    stop: std::os::fd::OwnedFd,
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
enum VpnFds {}

use calibox_webapi::ControlError;
use engine::Engine;
use std::path::{Path, PathBuf};
use upgrade::Upgrade;

struct Runtime {
    path: PathBuf,
    os: Arc<dyn Platform>,
    vpn: Option<VpnFds>,
    updates: calibox_config::Updates,
    data_dir: PathBuf,
    handle: reload::Handle,
    operation: tokio::sync::Mutex<()>,
    current: parking_lot::RwLock<std::sync::Weak<Engine>>,
}

struct Services {
    cfg: Config,
    engine: Arc<Engine>,
}

impl Runtime {
    fn prepare(self: &Arc<Self>, cfg: Config, check: bool) -> Result<Services> {
        ensure!(
            cfg.updates == self.updates,
            "update sources are fixed at startup"
        );
        upgrade::validate(&cfg.updates)?;
        #[cfg(any(target_os = "macos", windows))]
        ensure!(
            cfg.proxy.system_proxy.is_none(),
            "unsupported system proxy platform"
        );
        if self.vpn.is_some() {
            ensure!(
                cfg.proxy.tun.is_some() && cfg.proxy.system_proxy.is_none(),
                "invalid VPN configuration"
            );
        } else if cfg!(target_os = "android") {
            ensure!(
                cfg.proxy.tun.is_none() && cfg.proxy.system_proxy.is_none(),
                "unsupported Android CLI settings"
            );
        }
        let mark = cfg
            .proxy
            .tun
            .as_ref()
            .filter(|tun| tun.options.auto_route || tun.options.auto_redirect)
            .map_or(0, |tun| tun.options.routing_mark);
        ensure!(
            mark == calibox_transport::net::routing_mark(),
            "changing the routing mark requires process restart"
        );
        let previous = self.current.read().upgrade();
        let mut engine = Engine::build(&cfg, self.os.clone(), check, previous.as_deref())?;
        engine.runtime = Some(self.clone());
        for inbound in &cfg.inbounds {
            Listener::new(inbound)?;
        }
        if let Some(tun) = &cfg.proxy.tun {
            for ip in tun.options.addresses()? {
                ensure!(
                    !engine
                        .dns
                        .pool
                        .as_ref()
                        .is_some_and(|pool| pool.contains(ip)),
                    "TUN address overlaps Fake-IP pool"
                );
            }
        }
        Ok(Services {
            cfg,
            engine: Arc::new(engine),
        })
    }

    async fn manage(
        self: &Arc<Self>,
        caller: &Engine,
        action: &str,
        body: serde_json::Value,
    ) -> Result<(), ControlError> {
        let _guard = self.operation.lock().await;
        if !std::ptr::eq(self.current.read().as_ptr(), caller) {
            return Err(ControlError::Invalid);
        }
        let fields = body.as_object().ok_or(ControlError::Invalid)?;
        if action != "/configs" && !fields.is_empty() {
            return Err(ControlError::Invalid);
        }
        let kind = match action {
            "/upgrade" if self.vpn.is_none() && self.updates.core.is_some() => "core",
            "/upgrade/geo" if self.updates.geoip.is_some() => "geo",
            "/upgrade/ui" if self.updates.ui.is_some() => "ui",
            "/configs" | "/restart" => {
                let runtime = self.clone();
                let next = tokio::task::spawn_blocking(move || -> Result<_> {
                    let cfg = match body.as_object().unwrap().len() {
                        0 => Config::load(&runtime.path)?,
                        1 => {
                            if let Some(payload) = body["payload"].as_str() {
                                Config::parse(&runtime.path, payload)?
                            } else {
                                let path = body["path"].as_str().context("missing path")?;
                                ensure!(
                                    path.is_empty()
                                        || Path::new(path).canonicalize()?
                                            == runtime.path.canonicalize()?,
                                    "expected startup file"
                                );
                                Config::load(&runtime.path)?
                            }
                        }
                        _ => anyhow::bail!("expected path or payload"),
                    };
                    runtime.prepare(cfg, false)
                })
                .await
                .map_err(|_| ControlError::Internal)?
                .map_err(|_| ControlError::Invalid)?;
                return self
                    .handle
                    .replace(Arc::new(next))
                    .await
                    .map_err(|_| ControlError::Internal);
            }
            _ => return Err(ControlError::Unsupported),
        };
        self.updates
            .apply(kind, &self.data_dir, Some(&self.data_dir.join("ui")))
            .await
            .map_err(|_| ControlError::Internal)?;
        tracing::info!(kind, "update installed");
        Ok(())
    }
}

#[async_trait::async_trait]
impl reload::Generation for Services {
    async fn start(&self, tasks: &mut JoinSet<Result<()>>) -> Result<()> {
        let cfg = &self.cfg;
        let engine = &self.engine;
        let runtime = engine.runtime.as_ref().unwrap();
        // Hold the bound services unpolled until the last fallible setup operation succeeds.
        let mut servers: Vec<calibox_tun::Service> = Vec::new();
        if let Some(address) = cfg.external_controller {
            let listener = TcpListener::bind(address).await?;
            servers.push(Box::pin(calibox_webapi::serve(
                listener,
                cfg.secret.clone(),
                engine.clone(),
            )));
        }
        if cfg.dns.enable {
            servers.push(Box::pin(
                calibox_dns::prepare(engine.dns.clone(), cfg.dns.listen).await?,
            ));
        }
        for inbound in &cfg.inbounds {
            let use_nat = inbound.node.kind == "tproxy"
                && inbound
                    .node
                    .decode::<calibox_inbound::tproxy::Config>()?
                    .endpoint_independent_nat;
            let service = Listener::new(inbound)?
                .start(packet_handler(engine.clone(), use_nat))
                .await?;
            servers.push(Box::pin(service));
        }
        if let Some(tun) = &cfg.proxy.tun {
            let settings = tun.options.clone();
            let name = tun.inbound.clone();
            let handler = packet_handler(engine.clone(), settings.endpoint_independent_nat);
            servers.push(match &runtime.vpn {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                Some(fds) => {
                    calibox_tun::prepare_fd(fds.tun.try_clone()?, settings, name, handler)?
                }
                _ => calibox_tun::prepare(settings, name, handler).await?,
            });
        }
        let guard = if let Some(binding) = &cfg.proxy.system_proxy {
            let inbound = cfg.inbound(&binding.inbound)?;
            Some(
                runtime
                    .os
                    .system_proxy(&inbound.node.kind, inbound.listen)?,
            )
        } else {
            None
        };
        let stats = engine.stats.clone();
        tasks.spawn(async move {
            let _guard = guard;
            stats.sample().await;
            Ok(())
        });
        for server in servers {
            tasks.spawn(server);
        }
        Ok(())
    }
    fn publish(&self) {
        let mut current = self.engine.runtime.as_ref().unwrap().current.write();
        if let Some(old) = current.upgrade()
            && !Arc::ptr_eq(&old, &self.engine)
        {
            old.stats.retired.cancel();
        }
        *current = Arc::downgrade(&self.engine);
        let dns = self.engine.dns.clone();
        calibox_transport::net::set_resolver(Some(Arc::new(move |host, port| {
            let dns = dns.clone();
            Box::pin(async move {
                dns.proxy_server_addresses(&host, port)
                    .await
                    .map_err(std::io::Error::other)
            })
        })));
        tracing::info!(
            dns = self.cfg.dns.enable,
            inbounds = self.cfg.inbounds.len(),
            "calibox-core starting"
        );
    }
}

async fn run(
    path: &Path,
    cfg: Config,
    os: Arc<dyn Platform>,
    check: bool,
    vpn: Option<VpnFds>,
) -> Result<()> {
    let (handle, supervisor) = reload::channel();
    let runtime = Arc::new(Runtime {
        path: path.to_owned(),
        os,
        vpn,
        handle,
        updates: cfg.updates.clone(),
        data_dir: cfg.data_dir.clone().context("missing data-dir")?,
        operation: Default::default(),
        current: Default::default(),
    });
    let initial = runtime.prepare(cfg, check)?;
    if check {
        println!("configuration valid");
        return Ok(());
    }
    let shutdown = async move {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(fds) = &runtime.vpn {
            let fd = fds.stop.try_clone()?;
            // SAFETY: the registration owns the duplicated descriptor until drop.
            let stop = unsafe { tokio::io::unix::AsyncFd::register(fd) }?;
            let _ready = stop.readable().await?;
            return Ok::<_, anyhow::Error>(());
        }
        platform::shutdown_signal()?.await;
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = shutdown => result,
        result = supervisor.run(Arc::new(initial)) => result,
    }
}

fn packet_handler(engine: Arc<Engine>, use_nat: bool) -> Arc<dyn calibox_transport::Handler> {
    if use_nat {
        Arc::new(fullcone::PacketHandler {
            endpoint: None,
            engine,
            mappings: Default::default(),
        })
    } else {
        engine
    }
}
