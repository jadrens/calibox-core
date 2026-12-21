//! Native connection lifecycle control on group and dialer switches:
//! - `reset-conn` (default): cancel active and in-flight TCP/UDP flows whose effective leaf or dialer hop changed.
//! - `keep-conn`: leave existing flows pinned to their original outbound/entry.
//! - `trans-conn`: reset TCP flows immediately; hot-migrate active UDP associations in-place
//!   (make-before-break with a brief drain window when exit changes, or release-then-reconnect
//!   when only the upstream dialer hop changes so remote FullCone GlobalID ports are reused).

use crate::dialer::Dialers;
use crate::engine::Dispatcher;
use crate::fullcone::PacketHandler;
use crate::stats::ConnChainsHandle;
use anyhow::{Context, Result};
use calibox_group::{Groups, SwitchBehavior};
use calibox_transport::udp::{Association, Datagram};
use calibox_transport::{CancellationToken, Flow, Stream};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const SHARDS: usize = 16;
const UDP_DRAIN_WINDOW: Duration = Duration::from_millis(1500);

#[derive(Clone, Debug)]
pub(crate) struct UdpMigrateCmd {
    pub(crate) seq: u64,
    pub(crate) new_chains: Vec<String>,
    pub(crate) same_exit: bool,
}

struct FlowRouteState {
    chains: Vec<String>,
    leaf: String,
    dialer_entry_id: Option<u64>,
    chains_handle: ConnChainsHandle,
}

enum FlowAction {
    Tcp {
        close: CancellationToken,
    },
    Udp {
        close: CancellationToken,
        migrate_tx: tokio::sync::watch::Sender<Option<UdpMigrateCmd>>,
    },
}

struct RegisteredFlow {
    state: Mutex<FlowRouteState>,
    action: FlowAction,
}

struct SwitchRegistryInner {
    next_id: AtomicU64,
    next_cmd_seq: AtomicU64,
    shards: [Mutex<HashMap<u64, Arc<RegisteredFlow>>>; SHARDS],
}

#[derive(Clone)]
pub(crate) struct SwitchRegistry(Arc<SwitchRegistryInner>);

impl Default for SwitchRegistry {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct SwitchGuard {
    registry: SwitchRegistry,
    id: u64,
    flow: Arc<RegisteredFlow>,
}

impl SwitchGuard {
    pub(crate) fn set_chains_handle(&self, handle: ConnChainsHandle) {
        self.flow.state.lock().chains_handle = handle;
    }
}

impl Drop for SwitchGuard {
    fn drop(&mut self) {
        let shard = (self.id as usize) & (SHARDS - 1);
        self.registry.0.shards[shard].lock().remove(&self.id);
    }
}

impl SwitchRegistry {
    pub(crate) fn new() -> Self {
        Self(Arc::new(SwitchRegistryInner {
            next_id: AtomicU64::new(1),
            next_cmd_seq: AtomicU64::new(0),
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }))
    }

    pub(crate) fn register_tcp(
        &self,
        chains: &[String],
        dialer_entry_id: Option<u64>,
        close: CancellationToken,
        chains_handle: ConnChainsHandle,
    ) -> Option<SwitchGuard> {
        if chains.len() <= 1 && dialer_entry_id.is_none() {
            return None;
        }
        let leaf = chains.first()?.clone();
        let id = self.0.next_id.fetch_add(1, Ordering::Relaxed);
        let flow = Arc::new(RegisteredFlow {
            state: Mutex::new(FlowRouteState {
                chains: chains.to_vec(),
                leaf,
                dialer_entry_id,
                chains_handle,
            }),
            action: FlowAction::Tcp { close },
        });
        let shard = (id as usize) & (SHARDS - 1);
        self.0.shards[shard].lock().insert(id, flow.clone());
        Some(SwitchGuard {
            registry: self.clone(),
            id,
            flow,
        })
    }

    pub(crate) fn register_udp(
        &self,
        chains: &[String],
        dialer_entry_id: Option<u64>,
        close: CancellationToken,
    ) -> Option<(
        SwitchGuard,
        tokio::sync::watch::Receiver<Option<UdpMigrateCmd>>,
    )> {
        if chains.len() <= 1 && dialer_entry_id.is_none() {
            return None;
        }
        let leaf = chains.first()?.clone();
        let (migrate_tx, migrate_rx) = tokio::sync::watch::channel(None);
        let id = self.0.next_id.fetch_add(1, Ordering::Relaxed);
        let flow = Arc::new(RegisteredFlow {
            state: Mutex::new(FlowRouteState {
                chains: chains.to_vec(),
                leaf,
                dialer_entry_id,
                chains_handle: ConnChainsHandle::default(),
            }),
            action: FlowAction::Udp { close, migrate_tx },
        });
        let shard = (id as usize) & (SHARDS - 1);
        self.0.shards[shard].lock().insert(id, flow.clone());
        Some((
            SwitchGuard {
                registry: self.clone(),
                id,
                flow,
            },
            migrate_rx,
        ))
    }

    /// Apply a group or dialer switch to all registered active and in-flight flows.
    /// Returns the set of leaf outbounds whose active tunnels changed so warm ICMP
    /// streams cached for those outbounds can be evicted.
    pub(crate) fn on_switch(
        &self,
        switched_group: Option<&str>,
        behavior: SwitchBehavior,
        groups: &Groups,
        dialers: &Dialers,
    ) -> HashSet<String> {
        let mut evicted_outbounds = HashSet::new();
        if behavior == SwitchBehavior::KeepConn {
            return evicted_outbounds;
        }

        for shard_mutex in &self.0.shards {
            let flows: Vec<Arc<RegisteredFlow>> = shard_mutex.lock().values().cloned().collect();
            for flow in flows {
                let mut st = flow.state.lock();
                let group_pos = switched_group.and_then(|target_group| {
                    st.chains
                        .iter()
                        .enumerate()
                        .skip(1)
                        .find_map(|(idx, g)| (g == target_group).then_some((idx, target_group)))
                });

                if let Some((idx, target_group)) = group_pos {
                    let Ok(mut new_chains) = groups.chains(target_group) else {
                        continue;
                    };
                    if idx + 1 < st.chains.len() {
                        new_chains.extend_from_slice(&st.chains[idx + 1..]);
                    }
                    let new_leaf = new_chains[0].clone();
                    let new_entry_id = dialers.entry_id(&new_leaf);
                    if new_leaf == st.leaf && new_entry_id == st.dialer_entry_id {
                        st.chains = new_chains.clone();
                        let handle = st.chains_handle.clone();
                        drop(st);
                        handle.set(new_chains);
                        continue;
                    }
                    evicted_outbounds.insert(st.leaf.clone());
                    let same_exit = new_leaf == st.leaf;
                    match &flow.action {
                        FlowAction::Tcp { close } => {
                            drop(st);
                            close.cancel();
                        }
                        FlowAction::Udp { close, migrate_tx } => {
                            if behavior == SwitchBehavior::ResetConn {
                                drop(st);
                                close.cancel();
                            } else {
                                let seq = self.0.next_cmd_seq.fetch_add(1, Ordering::Relaxed) + 1;
                                st.chains = new_chains.clone();
                                st.leaf = new_leaf;
                                st.dialer_entry_id = new_entry_id;
                                drop(st);
                                migrate_tx.send_replace(Some(UdpMigrateCmd {
                                    seq,
                                    new_chains,
                                    same_exit,
                                }));
                            }
                        }
                    }
                    continue;
                }

                // Check if the flow's leaf outbound had its upstream dialer chain replaced.
                let current_entry_id = dialers.entry_id(&st.leaf);
                if current_entry_id != st.dialer_entry_id {
                    evicted_outbounds.insert(st.leaf.clone());
                    match &flow.action {
                        FlowAction::Tcp { close } => {
                            drop(st);
                            close.cancel();
                        }
                        FlowAction::Udp { close, migrate_tx } => {
                            if behavior == SwitchBehavior::ResetConn {
                                drop(st);
                                close.cancel();
                            } else {
                                let seq = self.0.next_cmd_seq.fetch_add(1, Ordering::Relaxed) + 1;
                                let new_chains = st.chains.clone();
                                st.dialer_entry_id = current_entry_id;
                                drop(st);
                                migrate_tx.send_replace(Some(UdpMigrateCmd {
                                    seq,
                                    new_chains,
                                    same_exit: true,
                                }));
                            }
                        }
                    }
                }
            }
        }
        evicted_outbounds
    }
}

/// Wraps `Stream` for callers of `Handler::connect` that discard `open_tcp`'s `CancellationToken`,
/// waking blocked reads/writes immediately when the connection's `CancellationToken` fires.
pub(crate) struct CancelAwareStream {
    close: CancellationToken,
    wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    inner: Stream,
}

impl CancelAwareStream {
    pub(crate) fn new(inner: Stream, close: CancellationToken) -> Self {
        let wait = Box::pin(close.clone().cancelled_owned());
        Self { close, wait, inner }
    }

    fn check_cancelled(&mut self, cx: &mut TaskContext<'_>) -> std::io::Result<()> {
        if self.close.is_cancelled() || self.wait.as_mut().poll(cx).is_ready() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "connection closed",
            ));
        }
        Ok(())
    }
}

impl AsyncRead for CancelAwareStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.check_cancelled(cx)?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CancelAwareStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.check_cancelled(cx)?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        self.check_cancelled(cx)?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.close.is_cancelled() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct UdpReconnectCtx {
    pub(crate) dispatcher: Dispatcher,
    pub(crate) flow: Flow,
    pub(crate) original_v4: Option<bool>,
    pub(crate) preserve_dest: bool,
    pub(crate) has_account: bool,
    pub(crate) mappings: Option<PacketHandler>,
}

type UdpConnectFut = Pin<Box<dyn Future<Output = Result<Association>> + Send>>;

pub(crate) struct SwitchUdp {
    guard: SwitchGuard,
    close: CancellationToken,
    migrate_rx: tokio::sync::watch::Receiver<Option<UdpMigrateCmd>>,
    last_seq: u64,
    ctx: Arc<UdpReconnectCtx>,
    chains_handle: ConnChainsHandle,
    current: Option<Association>,
    draining: Option<(Association, tokio::time::Instant)>,
    connecting: Option<(Vec<String>, UdpConnectFut)>,
    last_reply_peer: Option<SocketAddr>,
}

impl SwitchUdp {
    pub(crate) fn new(
        guard: SwitchGuard,
        close: CancellationToken,
        migrate_rx: tokio::sync::watch::Receiver<Option<UdpMigrateCmd>>,
        ctx: Arc<UdpReconnectCtx>,
        initial: Association,
    ) -> Self {
        let last_reply_peer = initial.reply_peer();
        Self {
            guard,
            close,
            migrate_rx,
            last_seq: 0,
            ctx,
            chains_handle: ConnChainsHandle::default(),
            current: Some(initial),
            draining: None,
            connecting: None,
            last_reply_peer,
        }
    }

    pub(crate) fn set_chains_handle(&mut self, handle: ConnChainsHandle) {
        self.guard.set_chains_handle(handle.clone());
        self.chains_handle = handle;
    }

    fn check_migrate_cmd(&mut self) -> Result<()> {
        let maybe_cmd = self.migrate_rx.borrow_and_update().clone();
        let Some(cmd) = maybe_cmd else {
            return Ok(());
        };
        if cmd.seq <= self.last_seq {
            return Ok(());
        }
        self.last_seq = cmd.seq;
        let new_leaf = cmd.new_chains[0].clone();
        if self.ctx.dispatcher.is_reject_node(&new_leaf) {
            self.current = None;
            self.draining = None;
            self.connecting = None;
            self.close.cancel();
            anyhow::bail!("route rejected");
        }
        if cmd.same_exit {
            // Release the old XUDP tunnel stream first so a remote calibox-core FullCone binding
            // drops `peers[target]` into its 60s GlobalID port-preservation window before the
            // reconnected stream arrives.
            self.current = None;
            self.draining = None;
        }
        let ctx = self.ctx.clone();
        let fut: UdpConnectFut = Box::pin(async move {
            ctx.dispatcher
                .open_raw_udp_outbound(
                    &new_leaf,
                    &ctx.flow,
                    ctx.original_v4,
                    ctx.preserve_dest,
                    ctx.has_account,
                    ctx.mappings.as_ref(),
                )
                .await
        });
        self.connecting = Some((cmd.new_chains, fut));
        Ok(())
    }

    fn install_connected(&mut self, new_chains: Vec<String>, new_assoc: Association) {
        self.chains_handle.set(new_chains);
        if let Some(old) = self.current.replace(new_assoc) {
            self.draining = Some((old, tokio::time::Instant::now() + UDP_DRAIN_WINDOW));
        }
    }
}

#[async_trait::async_trait]
impl Datagram for SwitchUdp {
    fn reply_peer(&self) -> Option<SocketAddr> {
        self.last_reply_peer
    }

    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        if self.close.is_cancelled() {
            anyhow::bail!("UDP session closed");
        }
        self.check_migrate_cmd()?;

        // If a migration is in progress (either same-exit hop switch where `current` was
        // released up front, or make-before-break exit switch not yet finished by `recv`),
        // complete establishing the new outbound before transmitting so every post-switch
        // datagram leaves via the newly selected route while keeping the old socket draining.
        if let Some((_, fut)) = &mut self.connecting {
            let res = tokio::select! {
                biased;
                _ = self.close.cancelled() => anyhow::bail!("UDP session closed"),
                res = fut.as_mut() => res,
            };
            let (new_chains, _) = self.connecting.take().unwrap();
            match res {
                Ok(new_assoc) => self.install_connected(new_chains, new_assoc),
                Err(err) => {
                    self.current = None;
                    self.draining = None;
                    self.close.cancel();
                    return Err(err);
                }
            }
        }

        let cur = self.current.as_mut().context("UDP session closed")?;
        tokio::select! {
            biased;
            _ = self.close.cancelled() => anyhow::bail!("UDP session closed"),
            res = cur.send(packet) => res,
        }
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.close.is_cancelled() {
                anyhow::bail!("UDP session closed");
            }
            self.check_migrate_cmd()?;
            if let Some((_, deadline)) = &self.draining
                && tokio::time::Instant::now() >= *deadline
            {
                self.draining = None;
            }

            enum Event {
                Closed,
                MigrateChanged,
                Connected(Result<Association>),
                CurrentPacket(Result<Vec<u8>>),
                DrainPacket(Result<Vec<u8>>),
                DrainExpired,
            }

            let close = &self.close;
            let migrate_rx = &mut self.migrate_rx;
            let connecting = self.connecting.as_mut().map(|(_, fut)| fut);
            let current = self.current.as_mut();
            let draining = self.draining.as_mut();

            let event = match (connecting, current, draining) {
                (Some(fut), Some(cur), Some((drain, deadline))) => {
                    let deadline = *deadline;
                    tokio::select! {
                        biased;
                        _ = close.cancelled() => Event::Closed,
                        Ok(()) = migrate_rx.changed() => Event::MigrateChanged,
                        res = fut.as_mut() => Event::Connected(res),
                        _ = tokio::time::sleep_until(deadline) => Event::DrainExpired,
                        pkt = cur.recv() => Event::CurrentPacket(pkt),
                        pkt = drain.recv() => Event::DrainPacket(pkt),
                    }
                }
                (Some(fut), Some(cur), None) => {
                    tokio::select! {
                        biased;
                        _ = close.cancelled() => Event::Closed,
                        Ok(()) = migrate_rx.changed() => Event::MigrateChanged,
                        res = fut.as_mut() => Event::Connected(res),
                        pkt = cur.recv() => Event::CurrentPacket(pkt),
                    }
                }
                (Some(fut), None, _) => {
                    tokio::select! {
                        biased;
                        _ = close.cancelled() => Event::Closed,
                        Ok(()) = migrate_rx.changed() => Event::MigrateChanged,
                        res = fut.as_mut() => Event::Connected(res),
                    }
                }
                (None, Some(cur), Some((drain, deadline))) => {
                    let deadline = *deadline;
                    tokio::select! {
                        biased;
                        _ = close.cancelled() => Event::Closed,
                        Ok(()) = migrate_rx.changed() => Event::MigrateChanged,
                        _ = tokio::time::sleep_until(deadline) => Event::DrainExpired,
                        pkt = cur.recv() => Event::CurrentPacket(pkt),
                        pkt = drain.recv() => Event::DrainPacket(pkt),
                    }
                }
                (None, Some(cur), None) => {
                    tokio::select! {
                        biased;
                        _ = close.cancelled() => Event::Closed,
                        Ok(()) = migrate_rx.changed() => Event::MigrateChanged,
                        pkt = cur.recv() => Event::CurrentPacket(pkt),
                    }
                }
                (None, None, _) => anyhow::bail!("UDP session closed"),
            };

            match event {
                Event::Closed => anyhow::bail!("UDP session closed"),
                Event::MigrateChanged => continue,
                Event::DrainExpired => {
                    self.draining = None;
                }
                Event::Connected(res) => {
                    let (new_chains, _) = self.connecting.take().unwrap();
                    match res {
                        Ok(new_assoc) => self.install_connected(new_chains, new_assoc),
                        Err(err) => {
                            self.current = None;
                            self.draining = None;
                            self.close.cancel();
                            return Err(err);
                        }
                    }
                }
                Event::CurrentPacket(res) => {
                    let pkt = res?;
                    self.last_reply_peer = self.current.as_ref().and_then(|c| c.reply_peer());
                    return Ok(pkt);
                }
                Event::DrainPacket(res) => match res {
                    Ok(pkt) => {
                        self.last_reply_peer =
                            self.draining.as_ref().and_then(|(d, _)| d.reply_peer());
                        return Ok(pkt);
                    }
                    Err(_) => {
                        self.draining = None;
                    }
                },
            }
        }
    }
}
