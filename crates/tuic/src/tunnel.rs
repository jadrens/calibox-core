//! Adapt a connected `calibox_transport::udp::Association` to Quinn's `AsyncUdpSocket`
//! contract so TUIC can chain through an upstream `dialer-proxy` UDP association.

use calibox_transport::udp::Association;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const CHANNEL_CAPACITY: usize = 512;
const MAX_RECEIVE_BATCH: usize = 32;

#[derive(Debug)]
pub struct TunnelUdpSocket {
    remote: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    worker: JoinHandle<()>,
}

impl TunnelUdpSocket {
    pub fn new(mut association: Association, remote: SocketAddr) -> Self {
        let (tx, mut outgoing) = mpsc::channel(CHANNEL_CAPACITY);
        let (incoming, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let worker = if let Some((mut tx_half, mut rx_half)) = association.try_split() {
            tokio::spawn(async move {
                let send_loop = async move {
                    while let Some(data) = outgoing.recv().await {
                        if tx_half.send(data).await.is_err() {
                            break;
                        }
                    }
                };
                let recv_loop = async move {
                    while let Ok(data) = rx_half.recv().await {
                        match incoming.try_send(data) {
                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                    }
                };
                tokio::select! {
                    _ = send_loop => {}
                    _ = recv_loop => {}
                }
            })
        } else {
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        data = outgoing.recv() => {
                            let Some(data) = data else { break };
                            if association.send(data).await.is_err() {
                                break;
                            }
                        }
                        data = association.recv() => {
                            let Ok(data) = data else { break };
                            match incoming.try_send(data) {
                                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    }
                }
            })
        };
        Self {
            remote,
            tx,
            rx: Mutex::new(rx),
            worker,
        }
    }
}

impl Drop for TunnelUdpSocket {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "TUIC dialer association closed")
}

struct Writable {
    tx: mpsc::Sender<Vec<u8>>,
    wait: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TUIC dialer poller")
    }
}

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let wait = this.wait.get_or_insert_with(|| {
            let tx = this.tx.clone();
            Box::pin(async move { tx.reserve_owned().await.map(drop).map_err(|_| closed()) })
        });
        let result = ready!(wait.as_mut().poll(cx));
        this.wait = None;
        Poll::Ready(result)
    }
}

impl AsyncUdpSocket for TunnelUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            tx: self.tx.clone(),
            wait: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.remote {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.tx
            .try_send(transmit.contents.to_vec())
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
                mpsc::error::TrySendError::Closed(_) => closed(),
            })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let limit = bufs.len().min(meta.len());
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut rx = self.rx.lock().unwrap();
        let mut count = 0;
        loop {
            let packet = if count == 0 {
                ready!(rx.poll_recv(cx)).ok_or_else(closed)?
            } else {
                match rx.try_recv() {
                    Ok(packet) => packet,
                    Err(_) => break,
                }
            };
            let len = packet.len();
            if len == 0 || len > bufs[count].len() {
                continue;
            }
            bufs[count][..len].copy_from_slice(&packet);
            meta[count] = RecvMeta {
                addr: self.remote,
                len,
                stride: len,
                ..Default::default()
            };
            count += 1;
            if count == limit {
                break;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn max_receive_batch(&self) -> usize {
        MAX_RECEIVE_BATCH
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(if self.remote.is_ipv4() {
            ([0; 4], 0).into()
        } else {
            ([0; 16], 0).into()
        })
    }
}
