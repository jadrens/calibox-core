use crate::{
    Config, Stack,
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

struct Device(AsyncFd<File>);

impl PacketDevice for Device {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0
            .async_io(Interest::READABLE, |mut file| file.read(buf))
            .await
    }
    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.0
            .async_io(Interest::WRITABLE, |mut file| file.write(packet))
            .await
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
        config.stack == Stack::Smoltcp
            && !config.auto_route
            && !config.auto_redirect
            && !config.strict_route
            && config.route_exclude_address.is_empty()
            && config.exclude_interface.is_empty()
            && config.exclude_uid.is_empty()
            && config.exclude_uid_range.is_empty(),
        "VpnService requires smoltcp and host-managed routing"
    );
    config.addresses()?;
    // SAFETY: fd is live for the entire query. F_GETFL takes no third argument.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        flags & libc::O_NONBLOCK != 0,
        "VpnService requires a nonblocking TUN"
    );
    // SAFETY: File owns the descriptor and never replaces it during registration.
    let device = Device(unsafe { AsyncFd::register(File::from(fd)) }?);
    Ok(Box::pin(stack::run(device, config, inbound, handler)))
}
