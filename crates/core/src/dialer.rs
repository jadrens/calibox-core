//! Connect a protocol's transport to its server through a fixed upstream handler.
use crate::{Flow, Handler, Origin, Stream, Target, udp::Association};
use anyhow::{Context, Result};
use std::sync::Arc;

#[derive(Clone)]
pub struct Dialer(Arc<dyn Handler>);

impl Dialer {
    pub fn new(handler: Arc<dyn Handler>) -> Self {
        Self(handler)
    }

    fn flow(host: &str, port: u16) -> Flow {
        Flow::new(Target::new(host, port), Origin::internal("dialer"))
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
