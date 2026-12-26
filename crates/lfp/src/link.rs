//! The sending half of a connection.
use crate::frame::{self, Addons, Kind};
use anyhow::Result;
use bytes::BytesMut;
use std::time::{Duration, Instant};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

/// Packets beyond this are dropped, which tells the sender to slow down.
const QUEUE: usize = 512;
/// So are packets that have waited longer than this.
const MAX_WAIT: Duration = Duration::from_millis(200);
/// How much is written at once.
const BATCH: usize = 16 * 1024;

pub(crate) enum Out {
    Packet(Vec<u8>, Instant),
    Frame(Kind, Addons),
}

impl Out {
    pub(crate) fn packet(packet: Vec<u8>) -> Self {
        Self::Packet(packet, Instant::now())
    }
}

pub(crate) type Queue = mpsc::Sender<Out>;

pub(crate) fn queue() -> (Queue, mpsc::Receiver<Out>) {
    mpsc::channel(QUEUE)
}

/// Runs until all senders are gone.
pub(crate) async fn write(
    mut io: impl AsyncWrite + Unpin,
    mut queue: mpsc::Receiver<Out>,
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(BATCH * 2);
    while let Some(first) = queue.recv().await {
        let mut next = Some(first);
        while let Some(out) = next {
            match out {
                Out::Packet(packet, queued) if queued.elapsed() <= MAX_WAIT => {
                    frame::put_packet(&mut buf, &packet);
                }
                Out::Packet(..) => {}
                Out::Frame(kind, addons) => frame::put(&mut buf, kind, &addons),
            }
            next = if buf.len() < BATCH {
                queue.try_recv().ok()
            } else {
                None
            };
        }
        if !buf.is_empty() {
            io.write_all(&buf).await?;
            io.flush().await?;
            buf.clear();
        }
    }
    io.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Reader;

    #[tokio::test]
    async fn drops_old_packets_and_keeps_the_rest() -> Result<()> {
        let packet = |last| {
            let mut packet = vec![0; 20];
            (packet[0], packet[3], packet[19]) = (0x45, 20, last);
            packet
        };
        let (tx, rx) = queue();
        let old = Instant::now().checked_sub(MAX_WAIT * 2).unwrap();
        tx.try_send(Out::Packet(packet(1), old)).ok().unwrap();
        tx.try_send(Out::packet(packet(2))).ok().unwrap();
        tx.try_send(Out::Frame(Kind::Close, Addons::default()))
            .ok()
            .unwrap();
        drop(tx);
        let (near, far) = tokio::io::duplex(4096);
        write(near, rx).await?;
        let mut reader = Reader::new(far);
        assert_eq!(reader.next().await?.1, packet(2));
        assert_eq!(reader.next().await?.0.kind, Kind::Close);
        Ok(())
    }
}
