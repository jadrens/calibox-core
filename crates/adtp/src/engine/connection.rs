use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::config::AdtpMode;
use crate::error::{AdtpError, Result};
use crate::mux::AdtpStream;

use super::datagram::DatagramQueue;
use super::types::{ConnCommand, ConnectionStats};

/// Handle to an established ADTP v1 connection (client or server side).
#[derive(Clone)]
pub struct AdtpConnection {
    pub(super) cid: u32,
    pub(super) mode: AdtpMode,
    pub(super) cmd_tx: mpsc::UnboundedSender<ConnCommand>,
    pub(super) datagram_tx: Arc<DatagramQueue>,
    pub(super) accept_stream_rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<AdtpStream>>>,
    pub(super) datagram_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Bytes>>>,
    pub(super) dgram_mux: Arc<std::sync::OnceLock<Arc<crate::dgram_mux::ClientDgramMux>>>,
    pub(super) stats: Arc<RwLock<ConnectionStats>>,
}

impl AdtpConnection {
    #[inline]
    pub fn cid(&self) -> u32 {
        self.cid
    }

    #[inline]
    pub fn mode(&self) -> AdtpMode {
        self.mode
    }

    pub fn stats(&self) -> ConnectionStats {
        self.stats.read().unwrap().clone()
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.stats.read().unwrap().peer_addr
    }

    pub async fn open_stream(&self) -> Result<AdtpStream> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(ConnCommand::OpenStream { reply: tx })
            .map_err(|_| AdtpError::Closed {
                code: 0,
                reason: "connection task closed".into(),
            })?;
        rx.await.map_err(|_| AdtpError::Closed {
            code: 0,
            reason: "connection closed before stream opened".into(),
        })?
    }

    pub async fn accept_stream(&self) -> Result<AdtpStream> {
        let mut rx = self.accept_stream_rx.lock().await;
        rx.recv().await.ok_or_else(|| AdtpError::Closed {
            code: 0,
            reason: "connection closed".into(),
        })
    }

    pub fn send_datagram(&self, data: Bytes) -> Result<()> {
        if self.cmd_tx.is_closed() {
            return Err(AdtpError::Closed {
                code: 0,
                reason: "connection closed".into(),
            });
        }
        self.datagram_tx.push(data);
        Ok(())
    }

    pub async fn recv_datagram(&self) -> Result<Bytes> {
        let mut rx = self.datagram_rx.lock().await;
        rx.recv().await.ok_or_else(|| AdtpError::Closed {
            code: 0,
            reason: "connection closed".into(),
        })
    }

    pub fn max_datagram_payload(&self) -> usize {
        usize::from(self.stats.read().unwrap().current_mtu)
            .saturating_sub(64)
            .max(512)
    }

    pub fn open_datagram_session(&self) -> Result<crate::dgram_mux::DgramSession> {
        if self.is_closed() {
            return Err(AdtpError::Closed {
                code: 0,
                reason: "connection closed".into(),
            });
        }
        let mux = self
            .dgram_mux
            .get_or_init(|| crate::dgram_mux::ClientDgramMux::spawn(Arc::clone(&self.datagram_rx)));
        Ok(mux.open_session(self.clone()))
    }

    /// Dynamically update the `dial` of FEC mode (`-100..=100`) and notify peer via `DIAL_UPDATE`.
    pub fn set_dial(&self, dial: i8) -> Result<()> {
        if !(-100..=100).contains(&dial) {
            return Err(AdtpError::InvalidConfig(
                "dial must be in -100..=100".into(),
            ));
        }
        if self.mode.is_retransmit() {
            return Err(AdtpError::InvalidConfig(
                "set_dial is only supported in FEC mode".into(),
            ));
        }
        self.cmd_tx
            .send(ConnCommand::SetDial(dial))
            .map_err(|_| AdtpError::Closed {
                code: 0,
                reason: "connection closed".into(),
            })
    }

    pub fn migrate_peer(&self, new_peer: SocketAddr) -> Result<()> {
        self.cmd_tx
            .send(ConnCommand::MigratePeer(new_peer))
            .map_err(|_| AdtpError::Closed {
                code: 0,
                reason: "connection closed".into(),
            })
    }

    pub(super) fn probe(&self) {
        let _ = self.cmd_tx.send(ConnCommand::Probe);
    }

    pub(super) fn abandon(&self, reason: &'static str) {
        let _ = self.cmd_tx.send(ConnCommand::Abandon(reason));
    }

    pub fn close(&self, code: u64, reason: impl Into<String>) {
        let _ = self.cmd_tx.send(ConnCommand::Close {
            code,
            reason: reason.into(),
        });
    }

    /// Resolve once the connection driver has terminated. Unlike a bare `Notify`, this also
    /// resolves when the connection was already closed before the call.
    pub async fn closed(&self) {
        self.cmd_tx.closed().await;
    }
}
