//! Puts the CRYPTO frames of an Initial exchange back together.

use super::packet::{Frame, frames};

/// Far more than a ClientHello or a ServerHello takes.
const MAX_LEN: usize = 4096;

#[derive(Default)]
pub(super) struct CryptoStream(Vec<Option<u8>>);

impl CryptoStream {
    /// Take the CRYPTO data out of a packet payload. `None` if it is not an Initial's.
    pub(super) fn add(&mut self, payload: &[u8]) -> Option<()> {
        for frame in frames(payload) {
            if let Frame::Crypto(offset, data) = frame? {
                let end = offset.checked_add(data.len()).filter(|&e| e <= MAX_LEN)?;
                if self.0.len() < end {
                    self.0.resize(end, None);
                }
                for (slot, &byte) in self.0[offset..end].iter_mut().zip(data) {
                    *slot = Some(byte);
                }
            }
        }
        Some(())
    }

    /// The first handshake message, once all of it is there.
    pub(super) fn message(&self) -> Option<Vec<u8>> {
        let head: Option<Vec<u8>> = self.0.get(..4)?.iter().copied().collect();
        let head = head?;
        let len = u32::from_be_bytes([0, head[1], head[2], head[3]]) as usize;
        self.0.get(..4 + len)?.iter().copied().collect()
    }
}
