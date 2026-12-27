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
/// How long the old association may block a datagram once a migration has started.
const UDP_SEND_GRACE: Duration = Duration::from_millis(500);

#[derive(Clone, Debug)]
pub(crate) struct UdpMigrateCmd {
    pub(crate) seq: u64,
    pub(crate) new_chains: Vec<String>,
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
    pub(crate) fn on_switch(
        &self,
        switched_group: Option<&str>,
        affected_dialer_outbounds: Option<&HashSet<String>>,
        behavior: SwitchBehavior,
        groups: &Groups,
        dialers: &Dialers,
    ) {
        if behavior == SwitchBehavior::KeepConn {
            // Keep existing flows pinned, but refresh `dialer_entry_id` for any retained flow
            // whose leaf was affected by this dialer switch so subsequent switches never
            // falsely re-trigger on the stale entry_id.
            if let Some(affected) = affected_dialer_outbounds
                && !affected.is_empty()
            {
                for shard_mutex in &self.0.shards {
                    let flows: Vec<Arc<RegisteredFlow>> =
                        shard_mutex.lock().values().cloned().collect();
                    for flow in flows {
                        let mut st = flow.state.lock();
                        if affected.contains(&st.leaf) {
                            st.dialer_entry_id = dialers.entry_id(&st.leaf);
                        }
                    }
                }
            }
            return;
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
                    if groups.is_load_balance(target_group) {
                        let chosen_member = &st.chains[idx - 1];
                        if groups.is_member_alive(target_group, chosen_member) {
                            continue;
                        }
                    }
                    let Ok(mut new_chains) = groups.chains(target_group) else {
                        continue;
                    };
                    if idx + 1 < st.chains.len() {
                        new_chains.extend_from_slice(&st.chains[idx + 1..]);
                    }
                    let new_leaf = new_chains[0].clone();
                    let new_entry_id = dialers.entry_id(&new_leaf);
                    let dialer_affected =
                        affected_dialer_outbounds.is_some_and(|set| set.contains(&new_leaf));
                    if new_leaf == st.leaf
                        && (!dialer_affected || new_entry_id == st.dialer_entry_id)
                    {
                        st.chains = new_chains.clone();
                        st.dialer_entry_id = new_entry_id;
                        let handle = st.chains_handle.clone();
                        drop(st);
                        handle.set(new_chains);
                        continue;
                    }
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
                                migrate_tx.send_replace(Some(UdpMigrateCmd { seq, new_chains }));
                            }
                        }
                    }
                    continue;
                }

                // Only check dialer entry replacement when this switch actually touched
                // `st.leaf`'s dialer graph (never on unrelated non-dialer `select` groups).
                if affected_dialer_outbounds.is_some_and(|set| set.contains(&st.leaf)) {
                    let current_entry_id = dialers.entry_id(&st.leaf);
                    if current_entry_id != st.dialer_entry_id {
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
                                    let seq =
                                        self.0.next_cmd_seq.fetch_add(1, Ordering::Relaxed) + 1;
                                    let new_chains = st.chains.clone();
                                    st.dialer_entry_id = current_entry_id;
                                    drop(st);
                                    migrate_tx
                                        .send_replace(Some(UdpMigrateCmd { seq, new_chains }));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Wraps `Stream` for callers of `Handler::connect` that discard `open_tcp`'s `CancellationToken`,
/// waking blocked reads/writes immediately when the connection's `CancellationToken` fires.
pub(crate) struct CancelAwareStream {
    close: CancellationToken,
    read_wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    write_wait: Pin<Box<dyn Future<Output = ()> + Send>>,
    inner: Stream,
}

impl CancelAwareStream {
    pub(crate) fn new(inner: Stream, close: CancellationToken) -> Self {
        let read_wait = Box::pin(close.clone().cancelled_owned());
        let write_wait = Box::pin(close.clone().cancelled_owned());
        Self {
            close,
            read_wait,
            write_wait,
            inner,
        }
    }

    fn check_read_cancelled(&mut self, cx: &mut TaskContext<'_>) -> std::io::Result<()> {
        if self.close.is_cancelled() || self.read_wait.as_mut().poll(cx).is_ready() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "connection closed",
            ));
        }
        Ok(())
    }

    fn check_write_cancelled(&mut self, cx: &mut TaskContext<'_>) -> std::io::Result<()> {
        if self.close.is_cancelled() || self.write_wait.as_mut().poll(cx).is_ready() {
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
        self.check_read_cancelled(cx)?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CancelAwareStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.check_write_cancelled(cx)?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        self.check_write_cancelled(cx)?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.close.is_cancelled() || self.write_wait.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Wraps a UDP `Association` so blocked `send`/`recv` calls abort immediately when the
/// connection's `CancellationToken` fires (used when neither `SwitchUdp` nor `MeteredUdp` wraps
/// the session, e.g. `DIRECT` UDP with connection stats disabled).
pub(crate) struct CancelAwareUdp {
    inner: Association,
    close: CancellationToken,
}

impl CancelAwareUdp {
    pub(crate) fn new(inner: Association, close: CancellationToken) -> Self {
        Self { inner, close }
    }
}

#[async_trait::async_trait]
impl Datagram for CancelAwareUdp {
    fn reply_peer(&self) -> Option<SocketAddr> {
        self.inner.reply_peer()
    }

    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        tokio::select! {
            biased;
            _ = self.close.cancelled() => anyhow::bail!("UDP session closed"),
            res = self.inner.send(packet) => res,
        }
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        tokio::select! {
            biased;
            _ = self.close.cancelled() => anyhow::bail!("UDP session closed"),
            res = self.inner.recv() => res,
        }
    }
}

pub(crate) struct UdpReconnectCtx {
    pub(crate) dispatcher: Dispatcher,
    pub(crate) flow: Flow,
    pub(crate) relookup: Option<crate::stats::Relookup>,
    pub(crate) original_v4: Option<bool>,
    pub(crate) preserve_dest: bool,
    pub(crate) has_account: bool,
    pub(crate) mappings: Option<PacketHandler>,
}

#[cfg(test)]
type CustomUdpConnectFn =
    Arc<dyn Fn(&str) -> Pin<Box<dyn Future<Output = Result<Association>> + Send>> + Send + Sync>;

enum UdpConnector {
    Dispatcher(Arc<UdpReconnectCtx>),
    #[cfg(test)]
    Custom {
        connect: CustomUdpConnectFn,
        reject_nodes: HashSet<String>,
    },
}

impl UdpConnector {
    fn is_reject_node(&self, leaf: &str) -> bool {
        match self {
            Self::Dispatcher(ctx) => ctx.dispatcher.is_reject_node(leaf),
            #[cfg(test)]
            Self::Custom { reject_nodes, .. } => reject_nodes.contains(leaf),
        }
    }

    fn spawn_connect(&self, leaf: String) -> tokio::task::JoinHandle<Result<Association>> {
        match self {
            Self::Dispatcher(ctx) => {
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    ctx.dispatcher
                        .open_raw_udp_outbound(
                            &leaf,
                            &ctx.flow,
                            ctx.relookup.as_ref(),
                            ctx.original_v4,
                            ctx.preserve_dest,
                            ctx.has_account,
                            ctx.mappings.as_ref(),
                        )
                        .await
                })
            }
            #[cfg(test)]
            Self::Custom { connect, .. } => {
                let fut = connect(&leaf);
                tokio::spawn(fut)
            }
        }
    }
}

struct PendingUdpConnect {
    new_chains: Vec<String>,
    handle: tokio::task::JoinHandle<Result<Association>>,
}

impl PendingUdpConnect {
    fn take_chains(&mut self) -> Vec<String> {
        std::mem::take(&mut self.new_chains)
    }
}

impl Drop for PendingUdpConnect {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub(crate) struct SwitchUdp {
    guard: SwitchGuard,
    close: CancellationToken,
    migrate_rx: tokio::sync::watch::Receiver<Option<UdpMigrateCmd>>,
    last_seq: u64,
    current_leaf: String,
    connector: UdpConnector,
    chains_handle: ConnChainsHandle,
    current: Option<Association>,
    draining: Option<(Association, tokio::time::Instant)>,
    connecting: Option<PendingUdpConnect>,
    last_reply_peer: Option<SocketAddr>,
}

impl SwitchUdp {
    pub(crate) fn new(
        guard: SwitchGuard,
        close: CancellationToken,
        migrate_rx: tokio::sync::watch::Receiver<Option<UdpMigrateCmd>>,
        ctx: Arc<UdpReconnectCtx>,
        initial_leaf: String,
        initial: Association,
    ) -> Self {
        let last_reply_peer = initial.reply_peer();
        Self {
            guard,
            close,
            migrate_rx,
            last_seq: 0,
            current_leaf: initial_leaf,
            connector: UdpConnector::Dispatcher(ctx),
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
        let Some(new_leaf) = cmd.new_chains.first().cloned() else {
            tracing::warn!(
                seq = cmd.seq,
                "ignoring UDP migrate command with empty chains"
            );
            return Ok(());
        };
        if self.connector.is_reject_node(&new_leaf) {
            self.current = None;
            self.draining = None;
            self.connecting = None;
            self.close.cancel();
            anyhow::bail!("route rejected");
        }
        // Compute `same_exit` against `SwitchUdp`'s own active `current_leaf` so coalesced
        // `watch::send_replace` transitions (e.g. A -> B -> B-dialer or A -> B -> A) always
        // pick the correct make-before-break vs release-then-reconnect strategy.
        let same_exit = new_leaf == self.current_leaf;
        if same_exit {
            // Release the old XUDP tunnel stream first so a remote calibox-core FullCone binding
            // drops `peers[target]` into its 60s GlobalID port-preservation window before the
            // reconnected stream arrives.
            self.current = None;
            self.draining = None;
        }
        let handle = self.connector.spawn_connect(new_leaf);
        self.connecting = Some(PendingUdpConnect {
            new_chains: cmd.new_chains,
            handle,
        });
        Ok(())
    }

    fn install_connected(&mut self, new_chains: Vec<String>, new_assoc: Association) {
        if let Some(leaf) = new_chains.first() {
            self.current_leaf = leaf.clone();
        }
        self.chains_handle.set(new_chains);
        if let Some(old) = self.current.replace(new_assoc) {
            self.draining = Some((old, tokio::time::Instant::now() + UDP_DRAIN_WINDOW));
        }
    }

    fn handle_connect_error(&mut self, err: anyhow::Error) -> Result<()> {
        if self.current.is_some() || self.migrate_rx.has_changed().unwrap_or(false) {
            tracing::warn!(
                %err,
                has_current = self.current.is_some(),
                "UDP migration candidate dial failed; keeping session alive"
            );
            return Ok(());
        }
        self.draining = None;
        self.close.cancel();
        Err(err)
    }
}

#[async_trait::async_trait]
impl Datagram for SwitchUdp {
    fn reply_peer(&self) -> Option<SocketAddr> {
        self.last_reply_peer
    }

    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let mut packet = Some(packet);
        loop {
            if self.close.is_cancelled() {
                anyhow::bail!("UDP session closed");
            }
            self.check_migrate_cmd()?;

            // Make-before-break: when `current` is still alive and a candidate dial is in
            // flight, poll `connecting` once non-blockingly so ready candidates promote
            // immediately while slow/stalled dials never block duplex send/recv.
            if self.current.is_some()
                && let Some(pending) = &mut self.connecting
                && let Some(joined) = futures_util::FutureExt::now_or_never(&mut pending.handle)
            {
                let mut pending = self.connecting.take().unwrap();
                let res = joined
                    .map_err(|e| anyhow::anyhow!("UDP migration task failed: {e}"))
                    .and_then(|r| r);
                match res {
                    Ok(new_assoc) => self.install_connected(pending.take_chains(), new_assoc),
                    Err(err) => self.handle_connect_error(err)?,
                }
            }

            if self.current.is_none() {
                let Some(pending) = &mut self.connecting else {
                    anyhow::bail!("UDP session closed");
                };
                enum ConnectWait {
                    Closed,
                    MigrateChanged,
                    Done(Result<Association>),
                }
                let wait = tokio::select! {
                    biased;
                    _ = self.close.cancelled() => ConnectWait::Closed,
                    Ok(()) = self.migrate_rx.changed() => ConnectWait::MigrateChanged,
                    joined = &mut pending.handle => ConnectWait::Done(
                        joined
                            .map_err(|e| anyhow::anyhow!("UDP migration task failed: {e}"))
                            .and_then(|r| r)
                    ),
                };
                match wait {
                    ConnectWait::Closed => anyhow::bail!("UDP session closed"),
                    ConnectWait::MigrateChanged => continue,
                    ConnectWait::Done(res) => {
                        let mut pending = self.connecting.take().unwrap();
                        match res {
                            Ok(new_assoc) => {
                                self.install_connected(pending.take_chains(), new_assoc)
                            }
                            Err(err) => {
                                self.handle_connect_error(err)?;
                                continue;
                            }
                        }
                    }
                }
            }

            if self.migrate_rx.has_changed().unwrap_or(false) {
                continue;
            }

            let pkt = packet.take().context("UDP packet already consumed")?;
            let retry_pkt = self.connecting.is_some().then(|| pkt.clone());
            let cur = self.current.as_mut().context("UDP session closed")?;
            enum SendWait {
                Closed,
                Stalled,
                Sent(Result<()>),
            }
            let migrating = self.connecting.is_some();
            let migrate_rx = &mut self.migrate_rx;
            let stalled = async move {
                if !migrating && migrate_rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(UDP_SEND_GRACE).await;
            };
            let wait = tokio::select! {
                biased;
                _ = self.close.cancelled() => SendWait::Closed,
                res = cur.send(pkt) => SendWait::Sent(res),
                () = stalled => SendWait::Stalled,
            };
            match wait {
                SendWait::Closed => anyhow::bail!("UDP session closed"),
                SendWait::Sent(Ok(())) => return Ok(()),
                SendWait::Stalled => {
                    self.check_migrate_cmd()?;
                    self.current = None;
                    let Some(retry) = retry_pkt else {
                        anyhow::ensure!(self.connecting.is_some(), "UDP session stalled");
                        tracing::debug!(
                            "lost a UDP datagram that a stalled association held as migration began"
                        );
                        return Ok(());
                    };
                    packet = Some(retry);
                }
                SendWait::Sent(Err(err)) => {
                    if let Some(retry) = retry_pkt {
                        tracing::debug!(
                            %err,
                            "retrying UDP datagram after current association failed during migration"
                        );
                        self.current = None;
                        packet = Some(retry);
                        continue;
                    }
                    self.check_migrate_cmd()?;
                    if self.connecting.is_some() {
                        self.current = None;
                        tracing::debug!(%err, "lost a UDP datagram because its association failed as migration began");
                        return Ok(());
                    }
                    return Err(err);
                }
            }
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
            let connecting = self.connecting.as_mut().map(|p| &mut p.handle);
            let current = self.current.as_mut();
            let draining = self.draining.as_mut();

            let event = match (connecting, current, draining) {
                (Some(fut), Some(cur), Some((drain, deadline))) => {
                    let deadline = *deadline;
                    tokio::select! {
                        biased;
                        _ = close.cancelled() => Event::Closed,
                        Ok(()) = migrate_rx.changed() => Event::MigrateChanged,
                        joined = fut => Event::Connected(
                            joined
                                .map_err(|e| anyhow::anyhow!("UDP migration task failed: {e}"))
                                .and_then(|r| r)
                        ),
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
                        joined = fut => Event::Connected(
                            joined
                                .map_err(|e| anyhow::anyhow!("UDP migration task failed: {e}"))
                                .and_then(|r| r)
                        ),
                        pkt = cur.recv() => Event::CurrentPacket(pkt),
                    }
                }
                (Some(fut), None, _) => {
                    tokio::select! {
                        biased;
                        _ = close.cancelled() => Event::Closed,
                        Ok(()) = migrate_rx.changed() => Event::MigrateChanged,
                        joined = fut => Event::Connected(
                            joined
                                .map_err(|e| anyhow::anyhow!("UDP migration task failed: {e}"))
                                .and_then(|r| r)
                        ),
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
                    let mut pending = self.connecting.take().unwrap();
                    match res {
                        Ok(new_assoc) => self.install_connected(pending.take_chains(), new_assoc),
                        Err(err) => self.handle_connect_error(err)?,
                    }
                }
                Event::CurrentPacket(res) => match res {
                    Ok(pkt) => {
                        self.last_reply_peer = self.current.as_ref().and_then(|c| c.reply_peer());
                        return Ok(pkt);
                    }
                    Err(err) => {
                        if self.connecting.is_some()
                            || self.migrate_rx.has_changed().unwrap_or(false)
                        {
                            tracing::debug!(
                                %err,
                                "dropping failed current UDP association while migration is in flight"
                            );
                            self.current = None;
                            continue;
                        }
                        return Err(err);
                    }
                },
                Event::DrainPacket(res) => match res {
                    Ok(pkt) => {
                        if self.current.is_none() {
                            self.last_reply_peer =
                                self.draining.as_ref().and_then(|(d, _)| d.reply_peer());
                        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    struct MockAssoc {
        peer: Option<SocketAddr>,
        sent_tx: mpsc::UnboundedSender<Vec<u8>>,
        recv_rx: mpsc::UnboundedReceiver<Result<Vec<u8>>>,
        dropped: Arc<AtomicBool>,
    }

    impl Drop for MockAssoc {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    #[async_trait::async_trait]
    impl Datagram for MockAssoc {
        fn reply_peer(&self) -> Option<SocketAddr> {
            self.peer
        }
        async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
            self.sent_tx
                .send(packet)
                .map_err(|_| anyhow::anyhow!("mock send closed"))
        }
        async fn recv(&mut self) -> Result<Vec<u8>> {
            self.recv_rx
                .recv()
                .await
                .unwrap_or_else(|| Err(anyhow::anyhow!("mock recv closed")))
        }
    }

    fn make_mock_assoc(
        peer: Option<SocketAddr>,
    ) -> (
        Association,
        mpsc::UnboundedReceiver<Vec<u8>>,
        mpsc::UnboundedSender<Result<Vec<u8>>>,
        Arc<AtomicBool>,
    ) {
        let (sent_tx, sent_rx) = mpsc::unbounded_channel();
        let (recv_tx, recv_rx) = mpsc::unbounded_channel();
        let dropped = Arc::new(AtomicBool::new(false));
        let assoc: Association = Box::new(MockAssoc {
            peer,
            sent_tx,
            recv_rx,
            dropped: dropped.clone(),
        });
        (assoc, sent_rx, recv_tx, dropped)
    }

    fn make_test_switch_udp(
        initial_leaf: &str,
        initial: Association,
        connect: CustomUdpConnectFn,
    ) -> (
        SwitchUdp,
        tokio::sync::watch::Sender<Option<UdpMigrateCmd>>,
        CancellationToken,
    ) {
        let registry = SwitchRegistry::new();
        let close = CancellationToken::new();
        let (migrate_tx, migrate_rx) = tokio::sync::watch::channel(None);
        let id = registry.0.next_id.fetch_add(1, Ordering::Relaxed);
        let flow = Arc::new(RegisteredFlow {
            state: Mutex::new(FlowRouteState {
                chains: vec![initial_leaf.to_owned(), "G".to_owned()],
                leaf: initial_leaf.to_owned(),
                dialer_entry_id: None,
                chains_handle: ConnChainsHandle::default(),
            }),
            action: FlowAction::Udp {
                close: close.clone(),
                migrate_tx: migrate_tx.clone(),
            },
        });
        let guard = SwitchGuard { registry, id, flow };
        let last_reply_peer = initial.reply_peer();
        let udp = SwitchUdp {
            guard,
            close: close.clone(),
            migrate_rx,
            last_seq: 0,
            current_leaf: initial_leaf.to_owned(),
            connector: UdpConnector::Custom {
                connect,
                reject_nodes: HashSet::from(["REJECT".to_owned()]),
            },
            chains_handle: ConnChainsHandle::default(),
            current: Some(initial),
            draining: None,
            connecting: None,
            last_reply_peer,
        };
        (udp, migrate_tx, close)
    }

    #[tokio::test]
    async fn h5_coalesced_a_to_b_to_b_dialer_and_a_to_b_to_a_use_actual_current_leaf() {
        // 1. A -> B -> B-dialer coalesced before poll: current_leaf is A, new_leaf is B -> same_exit=false (A stays alive!)
        let (assoc_a, mut sent_a, _recv_a, dropped_a) = make_mock_assoc(None);
        let gate = Arc::new(tokio::sync::Notify::new());
        let gate_c = gate.clone();
        let connect: CustomUdpConnectFn = Arc::new(move |_leaf| {
            let gate = gate_c.clone();
            Box::pin(async move {
                gate.notified().await;
                let (a, _, _, _) = make_mock_assoc(None);
                Ok(a)
            })
        });
        let (mut udp, tx, _close) = make_test_switch_udp("A", assoc_a, connect);
        // Simulate coalesced watch updates: A -> B, then B-dialer (chains still start with B).
        tx.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        tx.send_replace(Some(UdpMigrateCmd {
            seq: 2,
            new_chains: vec!["B".into(), "G".into()],
        }));
        udp.send(b"still-on-a".to_vec()).await.unwrap();
        assert!(
            !dropped_a.load(Ordering::Acquire),
            "A must remain alive during A->B->B-dialer"
        );
        assert_eq!(sent_a.recv().await.unwrap(), b"still-on-a");
        gate.notify_waiters();

        // 2. A -> B -> A coalesced before poll: current_leaf is A, new_leaf is A -> same_exit=true (A dropped before reconnect!)
        let (assoc_a2, _sent_a2, _recv_a2, dropped_a2) = make_mock_assoc(None);
        let dropped_a2_check = dropped_a2.clone();
        let saw_dropped = Arc::new(AtomicBool::new(false));
        let saw_dropped_c = saw_dropped.clone();
        let (sent_new_tx, mut sent_new_rx) = mpsc::unbounded_channel();
        let connect2: CustomUdpConnectFn = Arc::new(move |_leaf| {
            let saw = saw_dropped_c.clone();
            let dropped_ref = dropped_a2_check.clone();
            let sent_tx = sent_new_tx.clone();
            Box::pin(async move {
                saw.store(dropped_ref.load(Ordering::Acquire), Ordering::Release);
                let (_r_tx, r_rx) = mpsc::unbounded_channel();
                Ok(Box::new(MockAssoc {
                    peer: None,
                    sent_tx,
                    recv_rx: r_rx,
                    dropped: Arc::new(AtomicBool::new(false)),
                }) as Association)
            })
        });
        let (mut udp2, tx2, _close2) = make_test_switch_udp("A", assoc_a2, connect2);
        tx2.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        tx2.send_replace(Some(UdpMigrateCmd {
            seq: 2,
            new_chains: vec!["A".into(), "G".into()],
        }));
        udp2.send(b"reconnected-a".to_vec()).await.unwrap();
        assert!(dropped_a2.load(Ordering::Acquire));
        assert!(
            saw_dropped.load(Ordering::Acquire),
            "old A must be released before reconnecting A"
        );
        assert_eq!(sent_new_rx.recv().await.unwrap(), b"reconnected-a");
    }

    #[tokio::test]
    async fn h6_make_before_break_send_nonblocking_candidate_error_and_supersede_stalled_dial() {
        // 1. Slow make-before-break candidate must NOT block send(); packets immediately use current A.
        let (assoc_a, mut sent_a, _recv_a, _dropped_a) = make_mock_assoc(None);
        let connect_slow: CustomUdpConnectFn = Arc::new(move |_| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(10)).await;
                anyhow::bail!("slow dial timed out")
            })
        });
        let (mut udp, tx, close) = make_test_switch_udp("A", assoc_a, connect_slow);
        tx.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        timeout(Duration::from_millis(200), udp.send(b"fast-on-a".to_vec()))
            .await
            .expect("send() must not block on slow candidate dial")
            .unwrap();
        assert_eq!(sent_a.recv().await.unwrap(), b"fast-on-a");
        assert!(!close.is_cancelled());

        // 2. Candidate dial returning Err preserves current A and does NOT cancel session.
        let (assoc_a2, mut sent_a2, _recv_a2, dropped_a2) = make_mock_assoc(None);
        let connect_fail: CustomUdpConnectFn =
            Arc::new(move |_| Box::pin(async move { anyhow::bail!("candidate failed") }));
        let (mut udp2, tx2, close2) = make_test_switch_udp("A", assoc_a2, connect_fail);
        tx2.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        // Trigger check_migrate_cmd and let background task finish with Err.
        udp2.send(b"first".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        udp2.send(b"still-alive".to_vec()).await.unwrap();
        assert!(
            !close2.is_cancelled(),
            "candidate error must not cancel session while current exists"
        );
        assert!(!dropped_a2.load(Ordering::Acquire));
        assert_eq!(sent_a2.recv().await.unwrap(), b"first");
        assert_eq!(sent_a2.recv().await.unwrap(), b"still-alive");

        // 3. Same-exit switch (`current` released) awaiting stalled dial is immediately superseded by newer migrate_rx!
        let (assoc_a3, _sent_a3, _recv_a3, _dropped_a3) = make_mock_assoc(None);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        let (sent_c_tx, mut sent_c_rx) = mpsc::unbounded_channel();
        let connect_supersede: CustomUdpConnectFn = Arc::new(move |leaf| {
            let n = calls_c.fetch_add(1, Ordering::Relaxed);
            let leaf = leaf.to_owned();
            let sent_tx = sent_c_tx.clone();
            Box::pin(async move {
                if n == 0 {
                    // Permanently stalled dial!
                    std::future::pending::<Result<Association>>().await
                } else {
                    assert_eq!(leaf, "C");
                    let (_r_tx, r_rx) = mpsc::unbounded_channel();
                    Ok(Box::new(MockAssoc {
                        peer: None,
                        sent_tx,
                        recv_rx: r_rx,
                        dropped: Arc::new(AtomicBool::new(false)),
                    }) as Association)
                }
            })
        });
        let (mut udp3, tx3, close3) = make_test_switch_udp("A", assoc_a3, connect_supersede);
        // Same-exit switch to A releases current immediately and stalls on call 0.
        tx3.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["A".into(), "G".into()],
        }));
        let tx3_clone = tx3.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            tx3_clone.send_replace(Some(UdpMigrateCmd {
                seq: 2,
                new_chains: vec!["C".into(), "G".into()],
            }));
        });
        timeout(Duration::from_secs(1), udp3.send(b"via-c".to_vec()))
            .await
            .expect("newer migrate_rx must supersede stalled dial")
            .unwrap();
        assert!(!close3.is_cancelled());
        assert_eq!(sent_c_rx.recv().await.unwrap(), b"via-c");
    }

    #[tokio::test]
    async fn h6_and_l4a_recv_survives_current_error_and_drain_preserves_reply_peer_and_empty_chains()
     {
        // 1. Current recv() returning Err while connecting is in-flight survives and switches to B.
        let peer_a: SocketAddr = "198.51.100.1:5000".parse().unwrap();
        let peer_b: SocketAddr = "198.51.100.2:6000".parse().unwrap();
        let (assoc_a, _sent_a, recv_a_tx, _dropped_a) = make_mock_assoc(Some(peer_a));
        let (assoc_b, _sent_b, recv_b_tx, _dropped_b) = make_mock_assoc(Some(peer_b));
        let assoc_b_slot = Arc::new(Mutex::new(Some(assoc_b)));
        let slot_c = assoc_b_slot.clone();
        let connect_b: CustomUdpConnectFn = Arc::new(move |_| {
            let slot = slot_c.clone();
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok(slot.lock().take().unwrap())
            })
        });
        let (mut udp, tx, close) = make_test_switch_udp("A", assoc_a, connect_b);
        tx.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        recv_a_tx
            .send(Err(anyhow::anyhow!("current dead")))
            .unwrap();
        recv_b_tx.send(Ok(b"from-b".to_vec())).unwrap();
        let pkt = timeout(Duration::from_secs(1), udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt, b"from-b");
        assert_eq!(udp.reply_peer(), Some(peer_b));
        assert!(!close.is_cancelled());

        // 2. L4a: DrainPacket from old draining association must NOT overwrite last_reply_peer while current is Some!
        let (assoc_old, _s1, recv_old_tx, _) = make_mock_assoc(Some(peer_a));
        let (assoc_new, _s2, recv_new_tx, _) = make_mock_assoc(Some(peer_b));
        let slot2 = Arc::new(Mutex::new(Some(assoc_new)));
        let slot2_c = slot2.clone();
        let connect_fast: CustomUdpConnectFn = Arc::new(move |_| {
            let slot = slot2_c.clone();
            Box::pin(async move { Ok(slot.lock().take().unwrap()) })
        });
        let (mut udp2, tx2, _close2) = make_test_switch_udp("A", assoc_old, connect_fast);
        tx2.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        recv_new_tx.send(Ok(b"new-pkt".to_vec())).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), udp2.recv())
                .await
                .unwrap()
                .unwrap(),
            b"new-pkt"
        );
        assert_eq!(udp2.reply_peer(), Some(peer_b));
        // Now deliver a late DrainPacket from old association (peer_a): reply_peer must stay peer_b!
        recv_old_tx.send(Ok(b"drain-pkt".to_vec())).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), udp2.recv())
                .await
                .unwrap()
                .unwrap(),
            b"drain-pkt"
        );
        assert_eq!(
            udp2.reply_peer(),
            Some(peer_b),
            "DrainPacket must not clobber last_reply_peer while current is active"
        );

        // 3. L4a: Empty new_chains command is safely ignored without panicking.
        tx2.send_replace(Some(UdpMigrateCmd {
            seq: 2,
            new_chains: vec![],
        }));
        recv_new_tx.send(Ok(b"after-empty".to_vec())).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), udp2.recv())
                .await
                .unwrap()
                .unwrap(),
            b"after-empty"
        );
    }

    #[tokio::test]
    async fn h7_cancel_aware_stream_split_wakes_both_reader_and_writer() {
        // Small duplex buffer filled completely so write_all() blocks AND read() blocks simultaneously.
        let (client, _server) = tokio::io::duplex(8);
        let close = CancellationToken::new();
        let mut wrapped = CancelAwareStream::new(Box::new(client), close.clone());
        // Fill the 8-byte duplex buffer so the next write blocks in Poll::Pending.
        wrapped.write_all(&[0xaa; 8]).await.unwrap();

        let (mut reader, mut writer) = tokio::io::split(wrapped);
        let read_task = tokio::spawn(async move {
            let mut buf = [0u8; 4];
            reader.read(&mut buf).await
        });
        let write_task = tokio::spawn(async move { writer.write_all(&[0xbb; 8]).await });

        // Give both tasks a moment to register their separate wakers and park in Pending.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!read_task.is_finished());
        assert!(!write_task.is_finished());

        close.cancel();

        let (r_res, w_res) = timeout(Duration::from_secs(1), async {
            tokio::join!(read_task, write_task)
        })
        .await
        .expect("both split reader and writer must wake promptly on close.cancel()");
        assert_eq!(
            r_res.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            w_res.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test]
    async fn send_never_drops_or_duplicates_packet_during_hot_migration() {
        struct GatedSendAssoc {
            started: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
            sent_tx: mpsc::UnboundedSender<Vec<u8>>,
        }

        #[async_trait::async_trait]
        impl Datagram for GatedSendAssoc {
            async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
                self.started.notify_one();
                self.release.notified().await;
                self.sent_tx
                    .send(packet)
                    .map_err(|_| anyhow::anyhow!("gated send closed"))
            }
            async fn recv(&mut self) -> Result<Vec<u8>> {
                std::future::pending().await
            }
        }

        // 1. Migration signal arriving while `cur.send(pkt)` is suspended must neither drop nor duplicate `pkt`.
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (sent_a_tx, mut sent_a_rx) = mpsc::unbounded_channel();
        let (sent_b_tx, mut sent_b_rx) = mpsc::unbounded_channel();
        let assoc_a: Association = Box::new(GatedSendAssoc {
            started: started.clone(),
            release: release.clone(),
            sent_tx: sent_a_tx,
        });
        let connect_b: CustomUdpConnectFn = Arc::new(move |_| {
            let sent_tx = sent_b_tx.clone();
            Box::pin(async move {
                let (_r_tx, r_rx) = mpsc::unbounded_channel();
                Ok(Box::new(MockAssoc {
                    peer: None,
                    sent_tx,
                    recv_rx: r_rx,
                    dropped: Arc::new(AtomicBool::new(false)),
                }) as Association)
            })
        });
        let (mut udp, tx, _close) = make_test_switch_udp("A", assoc_a, connect_b);
        let send_task = tokio::spawn(async move {
            udp.send(b"in-flight".to_vec()).await.unwrap();
            udp
        });
        started.notified().await;
        tx.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        tokio::task::yield_now().await;
        release.notify_one();

        let mut udp = timeout(Duration::from_secs(1), send_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent_a_rx.try_recv().unwrap(), b"in-flight");
        assert!(sent_a_rx.try_recv().is_err());
        assert!(sent_b_rx.try_recv().is_err());

        // Subsequent send picks up the migration and delivers on B.
        release.notify_one();
        udp.send(b"after-switch".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        udp.send(b"on-b".to_vec()).await.unwrap();
        assert_eq!(sent_b_rx.recv().await.unwrap(), b"on-b");

        // 2. When `current.send(pkt)` fails during an active migration window, `pkt` is retried once on B.
        let (assoc_dead, dead_rx, _recv_dead, _) = make_mock_assoc(None);
        drop(dead_rx);
        let (sent_b2_tx, mut sent_b2_rx) = mpsc::unbounded_channel();
        let gate_b2 = Arc::new(tokio::sync::Notify::new());
        let gate_b2_c = gate_b2.clone();
        let connect_b2: CustomUdpConnectFn = Arc::new(move |_| {
            let gate = gate_b2_c.clone();
            let sent_tx = sent_b2_tx.clone();
            Box::pin(async move {
                gate.notified().await;
                let (_r_tx, r_rx) = mpsc::unbounded_channel();
                Ok(Box::new(MockAssoc {
                    peer: None,
                    sent_tx,
                    recv_rx: r_rx,
                    dropped: Arc::new(AtomicBool::new(false)),
                }) as Association)
            })
        });
        let (mut udp2, tx2, _close2) = make_test_switch_udp("A", assoc_dead, connect_b2);
        tx2.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        let release_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            gate_b2.notify_one();
        });
        timeout(Duration::from_secs(1), udp2.send(b"retried-once".to_vec()))
            .await
            .unwrap()
            .unwrap();
        release_task.await.unwrap();
        assert_eq!(sent_b2_rx.try_recv().unwrap(), b"retried-once");
        assert!(sent_b2_rx.try_recv().is_err());

        // 3. A current association that blocks must not hold up the migration.
        let (sent_tx, _sent_rx) = mpsc::unbounded_channel();
        let blocked: Association = Box::new(GatedSendAssoc {
            started: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
            sent_tx,
        });
        let (sent_b3_tx, mut sent_b3_rx) = mpsc::unbounded_channel();
        let connect_b3: CustomUdpConnectFn = Arc::new(move |_| {
            let sent_tx = sent_b3_tx.clone();
            Box::pin(async move {
                let (_r_tx, r_rx) = mpsc::unbounded_channel();
                Ok(Box::new(MockAssoc {
                    peer: None,
                    sent_tx,
                    recv_rx: r_rx,
                    dropped: Arc::new(AtomicBool::new(false)),
                }) as Association)
            })
        });
        let (mut udp3, tx3, _close3) = make_test_switch_udp("A", blocked, connect_b3);
        tx3.send_replace(Some(UdpMigrateCmd {
            seq: 1,
            new_chains: vec!["B".into(), "G".into()],
        }));
        timeout(Duration::from_secs(2), udp3.send(b"unblocked".to_vec()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent_b3_rx.try_recv().unwrap(), b"unblocked");

        // 4. A command that starts nothing does not hide the error of the association.
        let (assoc_dead, dead_rx, _recv_dead, _) = make_mock_assoc(None);
        drop(dead_rx);
        let connect: CustomUdpConnectFn =
            Arc::new(|_| Box::pin(async { anyhow::bail!("not expected") }));
        let (mut udp4, tx4, _close4) = make_test_switch_udp("A", assoc_dead, connect);
        tx4.send_replace(None);
        assert!(udp4.send(b"x".to_vec()).await.is_err());
        assert!(udp4.current.is_some());
    }
}
