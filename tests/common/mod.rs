use std::sync::{
    LazyLock,
    atomic::{AtomicU32, Ordering},
};
use tokio::net::TcpListener;

static NEXT: LazyLock<AtomicU32> =
    LazyLock::new(|| AtomicU32::new(std::process::id().wrapping_mul(97)));

/// A listener on a port that stays free after it is dropped, until the core under test binds it.
/// Port 0 would give one that an outgoing connection or another test can take in between.
pub async fn listen() -> std::io::Result<TcpListener> {
    loop {
        let port = 10_000 + (NEXT.fetch_add(1, Ordering::Relaxed) % 22_000) as u16;
        match TcpListener::bind(("127.0.0.1", port)).await {
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
            result => return result,
        }
    }
}
