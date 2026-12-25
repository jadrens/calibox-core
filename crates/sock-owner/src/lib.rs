//! Finds the process that opened a local socket with an eBPF program, which records it when the
//! socket is made. The program is built from `tools/kernel/ebpf/sock-owner` with `make -C tools/kernel/ebpf/sock-owner embed`.
//!
//! Nothing is pinned, so the kernel removes everything when calibox exits.
#![cfg(target_os = "linux")]

mod tracker;
mod wire;

use calibox_linux::SocketOwner;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use tracker::Tracker;

enum State {
    /// Not set up by [`start`] or [`stop`], so never loaded.
    Unused,
    Stopped,
    /// Loading failed, or is under way.
    Unavailable,
    Active(Arc<Tracker>),
}

static STATE: RwLock<State> = RwLock::new(State::Unused);

fn set(state: State) {
    *STATE.write().unwrap_or_else(|e| e.into_inner()) = state;
}

/// Loads and attaches the programs, unless they already are. Without them [`lookup`] finds nothing.
pub fn start() {
    static LOADING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _loading = LOADING.lock().unwrap_or_else(|e| e.into_inner());
    if matches!(
        *STATE.read().unwrap_or_else(|e| e.into_inner()),
        State::Active(_)
    ) {
        return;
    }
    match Tracker::load() {
        Ok(tracker) => {
            tracing::info!("eBPF process lookup loaded");
            set(State::Active(Arc::new(tracker)));
        }
        Err(error) => {
            tracing::info!("eBPF process lookup is not loaded, using /proc: {error:#}");
            set(State::Unavailable);
        }
    }
}

/// Detaches the programs. A later [`lookup`] loads them again.
pub fn stop() {
    set(State::Stopped);
}

/// The owner of the local socket `source`. `targets` are the remote addresses it can have.
///
/// `None` also means that the socket is older than the programs, or that the answer is not certain.
pub fn lookup(
    source: SocketAddr,
    targets: impl IntoIterator<Item = SocketAddr>,
    network: &str,
    inspect_process: bool,
) -> Option<SocketOwner> {
    let tracker = match &*STATE.read().unwrap_or_else(|e| e.into_inner()) {
        State::Active(tracker) => Some(tracker.clone()),
        State::Stopped => None,
        State::Unused | State::Unavailable => return None,
    };
    let Some(tracker) = tracker else {
        start_later();
        return None;
    };
    tracker.lookup(source, targets, network, inspect_process)
}

/// Process lookup was switched on at runtime. This connection does not wait for it.
fn start_later() {
    let mut state = STATE.write().unwrap_or_else(|e| e.into_inner());
    if matches!(*state, State::Stopped) {
        *state = State::Unavailable;
        std::thread::spawn(start);
    }
}
