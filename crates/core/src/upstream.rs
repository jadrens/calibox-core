//! How a node reaches its server.
use crate::{
    Dialer, Stream,
    net::{
        BindOptions, Congestion, HappyEyeballs, HostResolver, Tfo,
        connect_addresses_with_congestion, interleave_addresses, resolve_host, tune_udp_socket,
        udp_socket_with_bind,
    },
    udp::{Association, Connected},
};
use anyhow::Result;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::net::{TcpStream, UdpSocket};

pub type AddressCheck = dyn Fn(IpAddr) -> bool + Send + Sync;

/// Every protocol connects with this, so that `dialer-proxy`, `interface-name`, `bind-address`,
/// `routing-mark` and the DNS servers work the same way for all.
#[derive(Clone, Default)]
pub struct Upstream {
    /// The node of `dialer-proxy`. It looks up the server itself.
    pub dialer: Option<Dialer>,
    /// Without it the system looks up names.
    pub resolver: Option<Arc<HostResolver>>,
    /// Refuses addresses that would lead back to us, such as fake IPs.
    pub usable: Option<Arc<AddressCheck>>,
    pub bind: BindOptions,
}

/// What a protocol wants from its connections.
#[derive(Clone, Debug, Default)]
pub struct ConnectOptions {
    pub tfo: Tfo,
    /// Without it the addresses are tried one after another.
    pub happy_eyeballs: Option<HappyEyeballs>,
    pub congestion: Option<Congestion>,
    /// See [`limit_unsent`](crate::net::limit_unsent).
    pub unsent_limit: Option<u32>,
    /// Bytes, unless the configuration sets the size. 0 keeps the size of the system.
    pub udp_buffer: usize,
}

impl Upstream {
    /// Only addresses that are `usable` and fit `bind-address`.
    pub async fn addresses(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let mut addresses = resolve_host(host, port, self.resolver.as_deref()).await?;
        if let Some(usable) = &self.usable {
            addresses.retain(|address| usable(address.ip()));
            if addresses.is_empty() {
                let message = format!("no usable address for {host}:{port}");
                return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, message));
            }
        }
        self.bind.filter_addresses(&addresses)
    }

    pub async fn tcp(&self, host: &str, port: u16, options: &ConnectOptions) -> Result<Stream> {
        match &self.dialer {
            Some(dialer) => dialer.tcp(host, port).await,
            None => Ok(Box::new(self.connect_tcp(host, port, options).await?)),
        }
    }

    pub async fn tcp_target(
        &self,
        target: &crate::Target,
        options: &ConnectOptions,
    ) -> Result<Stream> {
        if self.dialer.is_none()
            && let crate::Host::Ip(ip) = target.host
        {
            let addr = self.check_ip_target(ip, target.port)?;
            return Ok(Box::new(self.connect_tcp_to(&[addr], options).await?));
        }
        let host = target.host.text();
        self.tcp(&host, target.port, options).await
    }

    pub async fn udp(
        &self,
        host: &str,
        port: u16,
        options: &ConnectOptions,
    ) -> Result<Association> {
        match &self.dialer {
            Some(dialer) => dialer.udp(host, port).await,
            None => {
                let socket = self.connect_udp(host, port, options).await?;
                Ok(Box::new(Connected(socket)))
            }
        }
    }

    pub async fn udp_target(
        &self,
        target: &crate::Target,
        options: &ConnectOptions,
    ) -> Result<Association> {
        if self.dialer.is_none()
            && let crate::Host::Ip(ip) = target.host
        {
            let addr = self.check_ip_target(ip, target.port)?;
            let socket = self.connect_udp_to(addr, options.udp_buffer).await?;
            return Ok(Box::new(Connected(socket)));
        }
        let host = target.host.text();
        self.udp(&host, target.port, options).await
    }

    fn check_ip_target(&self, ip: IpAddr, port: u16) -> io::Result<SocketAddr> {
        if let Some(usable) = &self.usable
            && !usable(ip)
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no usable address for {ip}:{port}"),
            ));
        }
        let allowed = if ip.is_ipv4() {
            self.bind.allows_ipv4()
        } else {
            self.bind.allows_ipv6()
        };
        if !allowed {
            let need = if self.bind.ipv4.is_some() {
                "IPv4"
            } else {
                "IPv6"
            };
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no {need} target address matches configured {need} bind-address"),
            ));
        }
        Ok(SocketAddr::new(ip, port))
    }

    /// A socket of our own, for callers that have ruled out a `dialer`.
    pub async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        options: &ConnectOptions,
    ) -> io::Result<TcpStream> {
        let addresses = self.addresses(host, port).await?;
        self.connect_tcp_to(&addresses, options).await
    }

    pub async fn connect_tcp_to(
        &self,
        addresses: &[SocketAddr],
        options: &ConnectOptions,
    ) -> io::Result<TcpStream> {
        let race = options.happy_eyeballs.as_ref();
        let congestion = options.congestion.as_ref();
        let connect =
            connect_addresses_with_congestion(addresses, options.tfo, race, &self.bind, congestion);
        let socket = connect.await?;
        if let Some(congestion) = congestion {
            congestion.apply(&socket);
        }
        if let Some(bytes) = options.unsent_limit {
            crate::net::limit_unsent(&socket, bytes);
        }
        Ok(socket)
    }

    /// See [`Self::connect_tcp`].
    pub async fn connect_udp(
        &self,
        host: &str,
        port: u16,
        options: &ConnectOptions,
    ) -> io::Result<UdpSocket> {
        let mut addresses = self.addresses(host, port).await?;
        if let Some(order) = &options.happy_eyeballs {
            addresses = interleave_addresses(&addresses, order.prioritize_ipv6, order.interleave);
        }
        let mut last = None;
        for address in addresses {
            match self.connect_udp_to(address, options.udp_buffer).await {
                Ok(socket) => return Ok(socket),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| {
            let message = format!("no address resolved for {host}:{port}");
            io::Error::new(io::ErrorKind::NotFound, message)
        }))
    }

    pub async fn connect_udp_to(&self, peer: SocketAddr, buffer: usize) -> io::Result<UdpSocket> {
        let socket = UdpSocket::from_std(self.open_udp(peer.is_ipv4(), buffer)?)?;
        socket.connect(peer).await?;
        Ok(socket)
    }

    /// Like [`Self::connect_udp_to`], for a socket that carries a whole tunnel
    /// ([`crate::net::receive_handle`]).
    pub fn connect_tunnel_to(&self, peer: SocketAddr, buffer: usize) -> io::Result<UdpSocket> {
        let socket = self.open_udp(peer.is_ipv4(), buffer)?;
        socket.connect(peer)?;
        crate::net::tunnel_socket(socket)
    }

    pub fn open_udp(&self, ipv4: bool, buffer: usize) -> io::Result<std::net::UdpSocket> {
        let socket = udp_socket_with_bind(ipv4, &self.bind)?;
        if buffer > 0 {
            tune_udp_socket(&socket, buffer);
        }
        Ok(socket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn connects_to_the_addresses_of_the_resolver() -> Result<()> {
        let _guard = crate::net::PRESSURE_LOCK.lock().await;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let (tcp_addr, udp_addr) = (tcp.local_addr()?, udp.local_addr()?);
        let resolver = move |host: String, _| -> crate::net::LookupFuture {
            Box::pin(async move {
                Ok(match host.as_str() {
                    "tcp.test" => vec![tcp_addr],
                    "udp.test" => vec!["[::1]:1".parse().unwrap(), udp_addr],
                    _ => vec![],
                })
            })
        };
        let upstream = Upstream {
            resolver: Some(Arc::new(resolver)),
            bind: BindOptions::default().with_ips(Some([127, 0, 0, 1].into()), None),
            ..Default::default()
        };
        let options = ConnectOptions::default();

        let mut client = upstream.tcp("tcp.test", 1, &options).await?;
        client.write_all(b"hi").await?;
        let mut data = [0; 2];
        tcp.accept().await?.0.read_exact(&mut data).await?;
        assert_eq!(&data, b"hi");

        assert_eq!(upstream.addresses("udp.test", 1).await?, [udp_addr]);
        let mut client = upstream.udp("udp.test", 1, &options).await?;
        client.send(b"hi".to_vec()).await?;
        assert_eq!(udp.recv(&mut data).await?, 2);

        assert!(upstream.tcp("unknown.test", 1, &options).await.is_err());
        assert!(upstream.udp("unknown.test", 1, &options).await.is_err());
        Ok(())
    }
}
