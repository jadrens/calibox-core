use std::{net::TcpListener as StdListener, ops::Range, sync::Mutex};
use tokio::net::{TcpListener, TcpSocket};

/// Listeners that reserve a block of ports for this process, and the unused ports of the last one.
static BLOCKS: Mutex<(Vec<StdListener>, Range<u16>)> = Mutex::new((Vec::new(), 0..0));

/// A port for the core under test. It stays free after the socket is dropped, while a port that the
/// system picks can go to an outgoing connection or another test. The socket does not listen: a
/// process that another test starts right now holds a copy for a moment, and would accept.
pub fn reserve() -> std::io::Result<TcpSocket> {
    loop {
        let socket = TcpSocket::new_v4()?;
        match socket.bind(([127, 0, 0, 1], next_port()).into()) {
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
            result => return result.map(|()| socket),
        }
    }
}

/// A listener of the test itself.
#[allow(dead_code)]
pub async fn listen() -> std::io::Result<TcpListener> {
    reserve()?.listen(1024)
}

fn next_port() -> u16 {
    let mut blocks = BLOCKS.lock().unwrap();
    if let Some(port) = blocks.1.next() {
        return port;
    }
    // Other test processes skip a block while its first port is taken.
    let (guard, first) = (std::process::id()..)
        .map(|n| 10_000 + (n % 220) as u16 * 100)
        .find_map(|first| Some((StdListener::bind(("127.0.0.1", first)).ok()?, first)))
        .unwrap();
    blocks.0.push(guard);
    blocks.1 = first + 2..first + 100;
    first + 1
}
