// SPDX-License-Identifier: GPL-3.0-or-later
// Sudoku v2 (tsudoku) outbound client implementing `calibox_transport::Handler`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::udp::Association;
use calibox_transport::{AddressFormat, ConnectOptions, Flow, Handler, Stream, Target, Upstream};

use crate::config::{Proxy, UdpMode};
use crate::conn::SessionStream;
use crate::handshake::ClientHandshake;
use crate::httpht::HttphtClient;
use crate::mux::MuxSession;
use crate::quic::QuicClientPool;

pub struct Outbound {
    name: String,
    config: Proxy,
    allow_udp: bool,
    udp_mode: UdpMode,
    httpmask_enabled: bool,
    hs: Arc<ClientHandshake>,
    slots: Vec<tokio::sync::Mutex<Option<Arc<MuxSession>>>>,
    next_slot: AtomicUsize,
    httpht: Option<Arc<HttphtClient>>,
    quic: Option<Arc<QuicClientPool>>,
    upstream: Upstream,
    connect_opts: ConnectOptions,
}

impl Outbound {
    pub fn new(config: Proxy) -> Result<Self> {
        Self::build(config, "sudoku".to_owned(), Upstream::default())
    }

    pub fn with_name(mut self, name: &str) -> Self {
        self.name = name.to_owned();
        if let Some(cc) = &self.config.congestion {
            self.connect_opts.congestion = Some(cc.clone().with_name("outbound", &self.name));
        }
        self
    }

    pub fn with_upstream(self, upstream: Upstream) -> Result<Self> {
        self.close_all_sync();
        Self::build(self.config.clone(), self.name.clone(), upstream)
    }

    pub fn new_with_upstream(config: Proxy, upstream: Upstream) -> Result<Self> {
        Self::build(config, "sudoku".to_owned(), upstream)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn build(config: Proxy, name: String, upstream: Upstream) -> Result<Self> {
        config.check()?;

        let hs = Arc::new(ClientHandshake::new(
            &config.server_key,
            &config.private_key,
            config.padding_rate,
            config.table_type.layout(),
        )?);

        let connect_opts = ConnectOptions {
            tfo: config.tfo,
            happy_eyeballs: config.happy_eyeballs.resolve(),
            congestion: config
                .congestion
                .clone()
                .map(|c| c.with_name("outbound", &name)),
            udp_buffer: 0,
            ..Default::default()
        };

        let httpmask_enabled = config.httpmask_enabled();
        let httpht = if httpmask_enabled {
            let hm = config.httpmask.as_ref().expect("httpmask enabled");
            Some(HttphtClient::new(
                &config.server_key,
                config.server.clone(),
                config.port,
                config.effective_http_host(),
                hm.tls,
                config.udp_mode == UdpMode::Force,
                &config.tls,
                config.effective_sni(),
                upstream.clone(),
                connect_opts.clone(),
            )?)
        } else {
            None
        };

        let quic = if !httpmask_enabled && config.udp_mode != UdpMode::Off {
            Some(QuicClientPool::new(
                Arc::clone(&hs),
                config.server.clone(),
                config.port,
                upstream.clone(),
                connect_opts.clone(),
            )?)
        } else {
            None
        };

        let mut slots = Vec::with_capacity(config.conns.max(1));
        for _ in 0..config.conns.max(1) {
            slots.push(tokio::sync::Mutex::new(None));
        }

        Ok(Self {
            name,
            allow_udp: config.allow_udp,
            udp_mode: config.udp_mode,
            httpmask_enabled,
            hs,
            slots,
            next_slot: AtomicUsize::new(0),
            httpht,
            quic,
            upstream,
            connect_opts,
            config,
        })
    }

    fn close_all_sync(&self) {
        for slot in &self.slots {
            if let Ok(mut guard) = slot.try_lock()
                && let Some(sess) = guard.take()
            {
                sess.close();
            }
        }
    }

    async fn reset_all(&self) {
        for slot in &self.slots {
            let mut guard = slot.lock().await;
            if let Some(sess) = guard.take() {
                sess.close();
            }
        }
        if let Some(httpht) = &self.httpht {
            httpht.reset().await;
        }
        if let Some(quic) = &self.quic {
            quic.reset().await;
        }
    }

    async fn dial_mux_session(&self) -> Result<Arc<MuxSession>> {
        if let Some(httpht) = &self.httpht {
            let carrier = httpht.open_stream();
            let session_stream = SessionStream::connect_client(carrier, &self.hs).map_err(|e| {
                tracing::warn!(
                    "sudoku outbound '{}' httpht handshake init failed: {e}",
                    self.name
                );
                e
            })?;
            Ok(MuxSession::client(session_stream))
        } else {
            let tcp = self
                .upstream
                .tcp(&self.config.server, self.config.port, &self.connect_opts)
                .await
                .map_err(|e| {
                    tracing::warn!("sudoku outbound '{}' TCP dial failed: {e}", self.name);
                    e
                })?;
            let session_stream = SessionStream::connect_client(tcp, &self.hs).map_err(|e| {
                tracing::warn!("sudoku outbound '{}' handshake init failed: {e}", self.name);
                e
            })?;
            Ok(MuxSession::client(session_stream))
        }
    }

    async fn acquire_slot_session(
        &self,
        slot_idx: usize,
        evict: Option<&Arc<MuxSession>>,
    ) -> Result<Arc<MuxSession>> {
        let mut guard = self.slots[slot_idx].lock().await;
        if let Some(existing) = guard.as_ref() {
            let is_evicted = evict.is_some_and(|old| Arc::ptr_eq(existing, old));
            if !is_evicted && existing.is_usable() {
                return Ok(Arc::clone(existing));
            }
            *guard = None;
        }
        let fresh = self.dial_mux_session().await?;
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn open_mux_tcp(&self, target: &Target) -> Result<Stream> {
        let mut addr = Vec::with_capacity(32);
        AddressFormat::SOCKS.put(&mut addr, target)?;
        let idx = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let sess = self.acquire_slot_session(idx, None).await?;
        match sess.open_stream(&addr) {
            Ok(st) => Ok(Box::new(st)),
            Err(_) => {
                let fresh = self.acquire_slot_session(idx, Some(&sess)).await?;
                Ok(Box::new(fresh.open_stream(&addr)?))
            }
        }
    }

    async fn open_mux_udp(&self, target: Target) -> Result<Association> {
        let idx = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let sess = self.acquire_slot_session(idx, None).await?;
        match sess.open_datagram(target.clone()) {
            Ok(dgram) => Ok(Box::new(dgram)),
            Err(_) => {
                let fresh = self.acquire_slot_session(idx, Some(&sess)).await?;
                Ok(Box::new(fresh.open_datagram(target)?))
            }
        }
    }
}

#[async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        if self.udp_mode == UdpMode::Force && !self.httpmask_enabled {
            let quic = self
                .quic
                .as_ref()
                .expect("QUIC pool enabled for force mode");
            return quic.open_tcp(&flow.target).await;
        }
        self.open_mux_tcp(&flow.target).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if !self.allow_udp {
            return Ok(None);
        }
        if let Some(quic) = &self.quic {
            let dgram = quic.open_udp(flow.target).await?;
            return Ok(Some(Box::new(dgram)));
        }
        let assoc = self.open_mux_udp(flow.target).await?;
        Ok(Some(assoc))
    }

    fn on_network_changed(&self) {
        for slot in &self.slots {
            if let Ok(mut guard) = slot.try_lock()
                && let Some(sess) = guard.take()
            {
                sess.close();
            }
        }
        let httpht = self.httpht.clone();
        let quic = self.quic.clone();
        if (httpht.is_some() || quic.is_some())
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                if let Some(h) = httpht {
                    h.reset().await;
                }
                if let Some(q) = quic {
                    q.reset().await;
                }
            });
        }
    }
}

impl Drop for Outbound {
    fn drop(&mut self) {
        self.close_all_sync();
        let _ = Self::reset_all;
    }
}
