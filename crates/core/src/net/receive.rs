//! A thread of its own for the sockets that carry whole tunnels.
//!
//! The workers of a tokio runtime look for what the network brings only when one of them has
//! nothing else to do. One that has just been woken for a packet may go on with a long task, while
//! the others sleep and none of them looks: on a small ARM processor packets waited 50 ms in their
//! socket. At the speed of a tunnel that fills any buffer. The system runs this thread as soon as
//! something arrives.

use std::sync::OnceLock;

use tokio::net::UdpSocket;
use tokio::runtime::{Builder, Handle};

fn receiver() -> Option<&'static Handle> {
    static RECEIVER: OnceLock<Option<Handle>> = OnceLock::new();
    RECEIVER
        .get_or_init(|| {
            let runtime = Builder::new_current_thread().enable_all().build().ok()?;
            let handle = runtime.handle().clone();
            std::thread::Builder::new()
                .name("tunnel-recv".to_owned())
                .spawn(move || runtime.block_on(std::future::pending::<()>()))
                .ok()?;
            Some(handle)
        })
        .as_ref()
}

/// The runtime to receive tunnel packets in. What runs there must not take long, nor start tasks
/// that do.
pub fn receive_handle() -> Handle {
    receiver().cloned().unwrap_or_else(Handle::current)
}

/// A socket whose arrivals are looked for in [`receive_handle`]. It may be used from anywhere.
pub fn tunnel_socket(socket: std::net::UdpSocket) -> std::io::Result<UdpSocket> {
    let handle = receive_handle();
    let _in = handle.enter();
    UdpSocket::from_std(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(flavor = "current_thread")]
    async fn receives_while_the_runtime_is_busy() {
        let open = || {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        };
        let (socket, sender) = (open(), open());
        sender.connect(socket.local_addr().unwrap()).unwrap();
        let socket = tunnel_socket(socket).unwrap();
        let (told, heard) = std::sync::mpsc::channel();
        receive_handle().spawn(async move {
            let mut buf = [0u8; 8];
            let n = socket.recv(&mut buf).await.unwrap();
            told.send(buf[..n].to_vec()).unwrap();
        });
        sender.send(b"packet").unwrap();
        // Blocks the only thread of this runtime.
        let got = heard.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, b"packet");
    }
}
