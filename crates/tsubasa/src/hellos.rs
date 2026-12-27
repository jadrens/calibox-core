// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Per-server memory of whether a peer accepts browser-accurate two-key ClientHellos
//! (`CAP_TWO_KEYS`), matching `relay/hellos.go`.

use std::collections::HashMap;

use parking_lot::Mutex;

/// Consecutive unanswered browser ClientHellos before assuming a previously upgraded
/// server was rolled back to <= 312.25 (~2 minutes of retries).
pub const HELLOS_UNANSWERED: usize = 20;

#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    takes: bool,
    left: usize,
}

/// Remembers which servers (`host:port`) announced `CAP_TWO_KEYS`.
#[derive(Debug, Default)]
pub struct Hellos {
    known: Mutex<HashMap<String, Entry>>,
}

impl Hellos {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reports whether `server` should be sent a two-key browser ClientHello (`!one_key`).
    /// Falls back to `link_browser` (`hello == "browser"`) before the first answer arrives.
    pub fn take(&self, server: &str, link_browser: bool) -> bool {
        let map = self.known.lock();
        map.get(server).map_or(link_browser, |e| e.takes)
    }

    /// Records that `server` answered a handshake and whether it announced `CAP_TWO_KEYS`.
    pub fn answered(&self, server: &str, takes: bool) {
        self.known
            .lock()
            .insert(server.to_owned(), Entry { takes, left: 0 });
    }

    /// Records that `server` left a two-key browser ClientHello unanswered.
    /// Reverts to `one_key` compatibility mode after [`HELLOS_UNANSWERED`] consecutive misses.
    pub fn unanswered(&self, server: &str) {
        let mut map = self.known.lock();
        let next_left = map.get(server).map_or(1, |e| e.left + 1);
        if next_left >= HELLOS_UNANSWERED {
            map.insert(
                server.to_owned(),
                Entry {
                    takes: false,
                    left: 0,
                },
            );
        } else {
            map.insert(
                server.to_owned(),
                Entry {
                    takes: true,
                    left: next_left,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hellos_learns_and_reverts_after_20_unanswered() {
        let h = Hellos::new();
        assert!(!h.take("edge.example.com:443", false));
        assert!(h.take("edge.example.com:443", true));

        h.answered("edge.example.com:443", true);
        assert!(h.take("edge.example.com:443", false));

        for _ in 0..(HELLOS_UNANSWERED - 1) {
            h.unanswered("edge.example.com:443");
            assert!(h.take("edge.example.com:443", false));
        }
        h.unanswered("edge.example.com:443");
        assert!(!h.take("edge.example.com:443", false));
    }
}
