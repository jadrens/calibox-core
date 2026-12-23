//! Connect a protocol's transport to its server through a fixed upstream handler.
use crate::{Flow, Handler, Stream, udp::Association};
use anyhow::{Context, Result};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[derive(Clone)]
pub struct Dialer(Arc<dyn Handler>);

impl Dialer {
    pub fn new(handler: Arc<dyn Handler>) -> Self {
        Self(handler)
    }

    fn flow(host: &str, port: u16) -> Flow {
        // These are transport connections, not authenticated inbound requests.
        // Separate associations to the same relay must not collide in an XUDP pool.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Flow {
            inbound: format!("dialer/{}", NEXT.fetch_add(1, Ordering::Relaxed)),
            user: None,
            source: ([0; 4], 0).into(),
            host: host.into(),
            port,
            ingress: Default::default(),
        }
    }

    pub async fn tcp(&self, host: &str, port: u16) -> Result<Stream> {
        self.0
            .connect(Self::flow(host, port))
            .await
            .context("dialer TCP connection failed")
    }

    pub async fn udp(&self, host: &str, port: u16) -> Result<Association> {
        self.0
            .associate(Self::flow(host, port))
            .await
            .context("dialer UDP association failed")?
            .context("dialer does not support UDP")
    }
}
