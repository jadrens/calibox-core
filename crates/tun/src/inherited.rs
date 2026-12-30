use crate::{
    Config,
    stack::{self, PacketDevice},
};
use anyhow::{Result, ensure};
use calibox_transport::Handler;
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, OwnedFd},
    sync::Arc,
};
use tokio::io::{Interest, unix::AsyncFd};

pub(crate) struct Device(AsyncFd<File>);

impl Device {
    pub(crate) fn from_owned_fd(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: fd is live for the entire query. F_GETFL takes no third argument.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if (flags & libc::O_NONBLOCK) == 0 {
            // SAFETY: fd is live and O_NONBLOCK is a valid file status flag.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: File owns the descriptor and never replaces it during registration.
        Ok(Self(unsafe { AsyncFd::register(File::from(fd)) }?))
    }
}

impl PacketDevice for Device {
    const LOCAL: bool = true;

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0
            .async_io(Interest::READABLE, |mut file| {
                loop {
                    match file.read(buf) {
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        other => return other,
                    }
                }
            })
            .await
    }
    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.0
            .async_io(Interest::WRITABLE, |mut file| {
                loop {
                    match file.write(packet) {
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        other => return other,
                    }
                }
            })
            .await
    }
}

impl PacketDevice for &Device {
    const LOCAL: bool = true;

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        (*self).read_packet(buf).await
    }
    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        (*self).write_packet(packet).await
    }
}

/// The host owns interface configuration and hands us a duplicate of a nonblocking fd.
pub async fn serve_fd(
    fd: OwnedFd,
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare_fd(fd, config, inbound, handler)?.await
}

pub fn prepare_fd(
    fd: OwnedFd,
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<super::Service> {
    ensure!(
        !config.auto_route
            && !config.linux.auto_redirect
            && !config.strict_route
            && !config.auto_route_lan
            && config.route_exclude_address.is_empty()
            && config.linux.exclude_interface.is_empty()
            && config.linux.include_interface.is_empty()
            && config.linux.exclude_uid.is_empty()
            && config.linux.exclude_uid_range.is_empty(),
        "VpnService requires host-managed routing"
    );
    config.validated_nets()?;
    tracing::info!(
        mtu = config.mtu,
        stack = ?config.stack,
        endpoint_independent_nat = config.endpoint_independent_nat,
        "inherited TUN started"
    );
    let device = Device::from_owned_fd(fd)?;
    let dispatcher = stack::Dispatcher::from_config(inbound, handler, &config, true);
    Ok(Box::pin(stack::run_tun(
        device, config, dispatcher, true, None,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Stack;
    use tokio::net::UnixDatagram;

    struct NoopHandler;

    #[async_trait::async_trait]
    impl Handler for NoopHandler {
        async fn connect(
            &self,
            _flow: calibox_transport::Flow,
        ) -> Result<calibox_transport::Stream> {
            anyhow::bail!("unused")
        }
    }

    fn dummy_fd() -> OwnedFd {
        let (a, _b) = UnixDatagram::pair().unwrap();
        a.into_std().unwrap().into()
    }

    #[tokio::test]
    async fn prepare_fd_accepts_all_stacks_with_host_managed_routing() {
        for stack in [Stack::Smoltcp, Stack::Mixed, Stack::System] {
            let cfg = Config {
                stack,
                addresses: vec!["172.19.0.1/30".into(), "fdfe:dcba:9876::1/126".into()],
                ..Config::default()
            };
            let service = prepare_fd(dummy_fd(), cfg, "vpn".into(), Arc::new(NoopHandler));
            assert!(service.is_ok(), "expected {stack:?} to be accepted");
        }
    }

    #[tokio::test]
    async fn prepare_fd_rejects_invalid_addresses_and_routing_options() {
        for stack in [Stack::Mixed, Stack::System] {
            let empty = Config {
                stack,
                addresses: Vec::new(),
                ..Config::default()
            };
            assert!(prepare_fd(dummy_fd(), empty, "vpn".into(), Arc::new(NoopHandler)).is_err());

            let loopback = Config {
                stack,
                addresses: vec!["127.0.0.1/8".into()],
                ..Config::default()
            };
            assert!(prepare_fd(dummy_fd(), loopback, "vpn".into(), Arc::new(NoopHandler)).is_err());
        }

        let bad_configs = [
            Config {
                auto_route: true,
                ..Config::default()
            },
            Config {
                linux: crate::LinuxOptions {
                    auto_redirect: true,
                    ..Default::default()
                },
                ..Config::default()
            },
            Config {
                strict_route: true,
                ..Config::default()
            },
            Config {
                auto_route_lan: true,
                ..Config::default()
            },
            Config {
                route_exclude_address: vec!["10.0.0.0/8".into()],
                ..Config::default()
            },
            Config {
                linux: crate::LinuxOptions {
                    exclude_interface: vec!["ap0".into()],
                    ..Default::default()
                },
                ..Config::default()
            },
            Config {
                linux: crate::LinuxOptions {
                    include_interface: vec!["docker0".into()],
                    ..Default::default()
                },
                ..Config::default()
            },
            Config {
                linux: crate::LinuxOptions {
                    exclude_uid: vec![1000],
                    ..Default::default()
                },
                ..Config::default()
            },
            Config {
                linux: crate::LinuxOptions {
                    exclude_uid_range: vec!["1000:1001".into()],
                    ..Default::default()
                },
                ..Config::default()
            },
        ];
        for cfg in bad_configs {
            let err = match prepare_fd(dummy_fd(), cfg, "vpn".into(), Arc::new(NoopHandler)) {
                Ok(_) => panic!("expected routing option to be rejected"),
                Err(err) => err,
            };
            assert!(err.to_string().contains("host-managed routing"), "{err}");
        }
    }
}
