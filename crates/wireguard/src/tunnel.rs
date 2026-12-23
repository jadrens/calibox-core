//! One encrypted tunnel to a server, and the task that runs it.
use crate::{TICK, config::OutboundConfig, packet_buffer, stack::Stack};
use anyhow::{Result, bail};
use boringtun::noise::{Tunn, TunnResult};
use calibox_transport::{CancellationToken, udp::Association};
use futures_util::FutureExt;
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::time::MissedTickBehavior;

/// Packets handled before the sockets run again.
const BATCH: usize = 64;
/// A WireGuard peer answers data within 10 seconds, if only with a keepalive.
const SILENCE: Duration = Duration::from_secs(20);

pub(crate) struct Tunnel {
    pub(crate) stack: Arc<Stack>,
    silent: Arc<AtomicBool>,
    /// No new connections will come. The task ends when the last one does.
    detached: CancellationToken,
    closed: CancellationToken,
}

impl Tunnel {
    /// Returns once the handshake is done.
    pub(crate) async fn open(
        link: Association,
        config: &OutboundConfig,
        tcp_buffer: usize,
    ) -> Result<Self> {
        let mut driver = Driver {
            link,
            noise: Tunn::new(
                config.private_key.secret(),
                config.public_key.public(),
                config.preshared_key.as_ref().map(|key| key.0),
                (config.persistent_keepalive > 0).then_some(config.persistent_keepalive),
                // Tells the messages of this tunnel from those of an earlier one.
                rand::random::<u32>() >> 8,
                None,
            ),
            stack: Arc::new(Stack::new(&config.addresses, config.mtu, tcp_buffer)),
            reserved: config.reserved,
            waiting_since: None,
            silent: Arc::default(),
            buf: packet_buffer(65535),
        };
        driver.handshake().await?;
        let tunnel = Self {
            stack: driver.stack.clone(),
            silent: driver.silent.clone(),
            detached: CancellationToken::new(),
            closed: CancellationToken::new(),
        };
        let (detached, closed) = (tunnel.detached.clone(), tunnel.closed.clone());
        tokio::spawn(async move {
            let stack = driver.stack.clone();
            if let Some(Err(error)) = closed.run_until_cancelled(driver.run(detached)).await {
                tracing::debug!(%error, "WireGuard tunnel closed");
            }
            stack.close();
        });
        Ok(tunnel)
    }

    /// Whether new connections should use this tunnel.
    pub(crate) fn is_usable(&self) -> bool {
        !self.stack.is_closed() && !self.silent.load(Ordering::Relaxed)
    }

    /// Ends all connections.
    pub(crate) fn close(&self) {
        self.stack.close();
        self.closed.cancel();
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.detached.cancel();
    }
}

struct Driver {
    link: Association,
    noise: Tunn,
    stack: Arc<Stack>,
    reserved: [u8; 3],
    /// When data was sent that has had no answer yet.
    waiting_since: Option<Instant>,
    silent: Arc<AtomicBool>,
    buf: Vec<u8>,
}

impl Driver {
    async fn send(link: &mut Association, reserved: [u8; 3], message: &[u8]) -> Result<()> {
        let mut message = message.to_vec();
        message[1..4].copy_from_slice(&reserved);
        link.send(message).await
    }

    async fn handshake(&mut self) -> Result<()> {
        let mut tick = tokio::time::interval(TICK);
        if let TunnResult::WriteToNetwork(data) =
            self.noise.format_handshake_initiation(&mut self.buf, false)
        {
            Self::send(&mut self.link, self.reserved, data).await?;
        }
        while self.noise.time_since_last_handshake().is_none() {
            tokio::select! {
                message = self.link.recv() => self.receive(message?).await?,
                _ = tick.tick() => { self.run_timers().await?; }
            }
        }
        Ok(())
    }

    /// Returns `false` if the session has expired.
    async fn run_timers(&mut self) -> Result<bool> {
        match self.noise.update_timers(&mut self.buf) {
            TunnResult::WriteToNetwork(data) => {
                Self::send(&mut self.link, self.reserved, data).await?;
            }
            TunnResult::Err(_) => return Ok(false),
            _ => {}
        }
        let silent = self
            .waiting_since
            .is_some_and(|since| since.elapsed() > SILENCE);
        self.silent.store(silent, Ordering::Relaxed);
        Ok(true)
    }

    async fn receive(&mut self, mut message: Vec<u8>) -> Result<()> {
        if message.len() < 4 || message.len() > 65535 {
            return Ok(());
        }
        message[1..4].fill(0);
        match self
            .noise
            .decapsulate(None::<IpAddr>, &message, &mut self.buf)
        {
            TunnResult::Err(error) => {
                tracing::debug!(?error, "WireGuard message rejected");
                return Ok(());
            }
            TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                self.stack.receive(packet);
            }
            TunnResult::WriteToNetwork(data) => {
                Self::send(&mut self.link, self.reserved, data).await?;
                // Packets that were waiting for the handshake.
                while let TunnResult::WriteToNetwork(data) =
                    self.noise.decapsulate(None, &[], &mut self.buf)
                {
                    Self::send(&mut self.link, self.reserved, data).await?;
                }
            }
            TunnResult::Done => {}
        }
        self.waiting_since = None;
        Ok(())
    }

    async fn run(&mut self, detached: CancellationToken) -> Result<()> {
        let stack = self.stack.clone();
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let (packets, delay) = stack.poll();
            for packet in packets {
                if let TunnResult::WriteToNetwork(data) =
                    self.noise.encapsulate(&packet, &mut self.buf)
                {
                    Self::send(&mut self.link, self.reserved, data).await?;
                }
                self.waiting_since.get_or_insert_with(Instant::now);
            }
            if detached.is_cancelled() && stack.is_idle() {
                return Ok(());
            }
            tokio::select! {
                message = self.link.recv() => {
                    self.receive(message?).await?;
                    for _ in 1..BATCH {
                        let Some(message) = self.link.recv().now_or_never() else { break };
                        self.receive(message?).await?;
                    }
                }
                () = stack.work() => {}
                () = tokio::time::sleep(delay.unwrap_or(TICK)), if delay.is_some() => {}
                () = detached.cancelled(), if !detached.is_cancelled() => {}
                _ = tick.tick() => {
                    // With open connections, the next packet starts a new session.
                    if !self.run_timers().await? && stack.is_idle() {
                        bail!("the session has expired");
                    }
                }
            }
        }
    }
}
