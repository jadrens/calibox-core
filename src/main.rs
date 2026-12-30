use anyhow::{Context, Result};
use std::path::PathBuf;
use tracing_subscriber::{EnvFilter, prelude::*};

fn clean_deleted_exe_path(path: PathBuf) -> PathBuf {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Some(s) = path.to_str()
            && let Some(stripped) = s.strip_suffix(" (deleted)")
            && !stripped.is_empty()
        {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn main() -> Result<()> {
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer().with_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
                ),
            )
            .with(calibox_webapi::monitor::log_layer())
            .init();
    } else {
        tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_filter(
                tracing_subscriber::filter::filter_fn(|meta| {
                    // Reports every idle WireGuard peer as an error.
                    !meta.target().starts_with("boringtun")
                        && calibox_webapi::monitor::allows_tracing_level(meta.level())
                }),
            ))
            .with(calibox_webapi::monitor::log_layer())
            .init();
    }
    if calibox::maybe_handle_env_commands()? {
        return Ok(());
    }
    let mut path: Option<PathBuf> = None;
    let mut check = false;
    let mut workdir: Option<PathBuf> = None;
    let mut ext_ctl: Option<String> = None;
    let mut service_mode = false;
    let mut service_name = String::from("calibox-core");
    let mut service_restart: Option<(String, u32)> = None;
    let mut args = std::env::args().skip(1).peekable();
    if args.next_if(|arg| arg == "convert").is_some() {
        return calibox::convert_cli::run(args);
    }
    if args.next_if(|arg| arg == "add-nodes").is_some() {
        return calibox::add_nodes_cli::run(args);
    }
    if args.next_if(|arg| arg == "keygen").is_some() {
        return calibox::keygen_cli::run(args);
    }
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "-f" | "--config" => {
                path = Some(args.next().context("missing config path")?.into());
            }
            "-t" | "--check" => check = true,
            "-d" => workdir = Some(args.next().context("missing workdir path")?.into()),
            "-ext-ctl" => {
                ext_ctl = Some(args.next().context("missing external controller address")?)
            }
            "--service" => service_mode = true,
            "--service-name" => {
                service_name = args.next().context("missing Windows service name")?;
            }
            "--service-restart" => {
                let name = args.next().context("missing service name")?;
                let pid: u32 = args
                    .next()
                    .context("missing wait pid")?
                    .parse()
                    .context("invalid wait pid")?;
                service_restart = Some((name, pid));
            }
            "-h" | "--help" => {
                println!(
                    "{0} [-c|-f config.yaml] [-d workdir] [-ext-ctl addr] [--check] [--service] [--service-name name]\n{0} convert --help\n{0} add-nodes --help\n{0} keygen --help",
                    env!("CARGO_PKG_NAME")
                );
                return Ok(());
            }
            "-v" | "-V" | "--version" => {
                println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            _ => anyhow::bail!("unknown option {arg}"),
        }
    }
    if let Some((svc_name, wait_pid)) = service_restart {
        #[cfg(windows)]
        return calibox_windows::service::restart_service(&svc_name, wait_pid);
        #[cfg(not(windows))]
        {
            let _ = (svc_name, wait_pid);
            anyhow::bail!("--service-restart is supported only on Windows");
        }
    }
    let initial_cwd = std::env::current_dir()?;
    let raw_exe = clean_deleted_exe_path(
        std::env::current_exe().context("failed to resolve current executable")?,
    );
    let exe_path = if raw_exe.is_relative() {
        initial_cwd.join(raw_exe)
    } else {
        raw_exe
    };
    #[cfg(windows)]
    calibox::cleanup_stale_core_backups(&exe_path);
    let data_dir = if let Some(dir) = workdir {
        if let Some(p) = &mut path
            && p.is_relative()
        {
            *p = initial_cwd.join(&*p);
        }
        std::env::set_current_dir(&dir)
            .with_context(|| format!("failed to chdir to {}", dir.display()))?;
        Some(std::env::current_dir()?)
    } else {
        None
    };
    let current_cwd = std::env::current_dir()?;
    let path = path.unwrap_or_else(|| PathBuf::from("config.yaml"));
    let abs_config_path = if path.is_relative() {
        current_cwd.join(&path)
    } else {
        path.clone()
    };
    let startup_perf = calibox::startup_perf_for_config(&abs_config_path);
    if !check {
        calibox::configure_allocator_with(
            startup_perf.linux.allocator_arenas,
            startup_perf.linux.allocator_trim,
        );
    }
    let exec_ctx = (!check).then(|| calibox::ExecContext {
        exe_path,
        config_path: abs_config_path,
        data_dir: data_dir.clone(),
        ext_ctl: ext_ctl.clone(),
    });
    let run_core = move || -> Result<()> {
        let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
        if startup_perf.worker_threads > 0 {
            rt_builder.worker_threads(startup_perf.worker_threads);
        }
        let stack_size = if cfg!(debug_assertions) {
            startup_perf.thread_stack_bytes.max(8 * 1024 * 1024)
        } else {
            startup_perf.thread_stack_bytes
        };
        let rt = rt_builder
            .max_blocking_threads(startup_perf.max_blocking_threads)
            .thread_stack_size(stack_size)
            .event_interval(startup_perf.tokio_event_interval)
            .global_queue_interval(startup_perf.tokio_global_queue_interval)
            .enable_all()
            .build()
            .context("failed to build Tokio runtime")?;
        let restart = rt.block_on(calibox::run_cli_with_exec(
            &path,
            check,
            data_dir.as_deref(),
            ext_ctl.as_deref(),
            exec_ctx,
        ))?;
        rt.shutdown_timeout(std::time::Duration::from_secs(2));
        if let Some(ctx) = restart {
            calibox::exec_replace(&ctx)?;
        }
        Ok(())
    };
    if service_mode {
        #[cfg(windows)]
        return calibox_windows::service::run_service(&service_name, run_core);
        #[cfg(not(windows))]
        {
            let _ = service_name;
            anyhow::bail!("--service is supported only on Windows");
        }
    }
    run_core()
}
