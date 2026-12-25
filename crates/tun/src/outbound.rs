//! Keeps outbound sockets bound to the physical default-route interface on
//! macOS and Windows while an auto-route TUN is up.
//!
//! The binding is what stops the proxy's own connections from being routed
//! back into the TUN, so it has to follow the default route: it is resolved
//! again on every network change, retried while a needed address family has
//! no default route yet (TUN started before the network came up), and
//! re-checked periodically in case a change notification was missed.

use std::{sync::Arc, time::Duration};

use tokio::sync::watch;

/// Retry interval while a needed address family has no physical default route.
const UNRESOLVED_RETRY: Duration = Duration::from_secs(3);
/// Safety re-check interval once everything needed is bound.
const PERIODIC_RECHECK: Duration = Duration::from_secs(60);

/// Physical default-route interface index per address family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OutboundInterfaces {
    pub(crate) v4: Option<u32>,
    pub(crate) v6: Option<u32>,
}

impl OutboundInterfaces {
    /// Applies a fresh lookup. A family that currently has no default route
    /// keeps its previous interface: connecting through a dead interface
    /// fails cleanly, while an unbound socket would loop back into the TUN.
    fn updated_with(self, fresh: Self) -> Self {
        Self {
            v4: fresh.v4.or(self.v4),
            v6: fresh.v6.or(self.v6),
        }
    }

    fn missing(self, need_v4: bool, need_v6: bool) -> bool {
        (need_v4 && self.v4.is_none()) || (need_v6 && self.v6.is_none())
    }
}

pub(crate) type Resolve = Arc<dyn Fn() -> OutboundInterfaces + Send + Sync>;

/// Runs until cancelled. `resolve` may block (it shells out to the system
/// routing tools); `apply` receives every change of the binding.
pub(crate) async fn follow_default_route(
    mut current: OutboundInterfaces,
    need_v4: bool,
    need_v6: bool,
    resolve: Resolve,
    apply: impl Fn(OutboundInterfaces),
    mut changes: watch::Receiver<u64>,
) {
    if current.missing(need_v4, need_v6) {
        tracing::warn!(
            ?current,
            "no physical default route for the TUN address families yet; outbound connections are unbound until one appears"
        );
    }
    let mut watch_alive = true;
    loop {
        let wait = if current.missing(need_v4, need_v6) {
            UNRESOLVED_RETRY
        } else {
            PERIODIC_RECHECK
        };
        tokio::select! {
            changed = changes.changed(), if watch_alive => {
                if changed.is_err() {
                    watch_alive = false;
                    continue;
                }
            }
            () = tokio::time::sleep(wait) => {}
        }
        let lookup = Arc::clone(&resolve);
        let Ok(fresh) = tokio::task::spawn_blocking(move || lookup()).await else {
            continue;
        };
        let next = current.updated_with(fresh);
        if next != current {
            tracing::info!(from = ?current, to = ?next, "outbound interface binding follows the default route");
            apply(next);
            current = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn iface(v4: Option<u32>, v6: Option<u32>) -> OutboundInterfaces {
        OutboundInterfaces { v4, v6 }
    }

    #[tokio::test(start_paused = true)]
    async fn binding_follows_late_and_changing_default_routes() {
        let answer = Arc::new(Mutex::new(iface(None, None)));
        let applied = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = watch::channel(0u64);
        let resolve: Resolve = {
            let answer = Arc::clone(&answer);
            Arc::new(move || *answer.lock().unwrap())
        };
        let task = tokio::spawn({
            let applied = Arc::clone(&applied);
            follow_default_route(
                iface(None, None),
                true,
                true,
                resolve,
                move |next| applied.lock().unwrap().push(next),
                rx,
            )
        });
        let settle = || async {
            for _ in 0..20 {
                tokio::task::yield_now().await;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };

        // Started before the network came up: retried without any notification.
        tokio::time::sleep(UNRESOLVED_RETRY * 2).await;
        assert!(applied.lock().unwrap().is_empty());
        *answer.lock().unwrap() = iface(Some(4), None);
        tokio::time::sleep(UNRESOLVED_RETRY + Duration::from_millis(100)).await;
        settle().await;
        assert_eq!(*applied.lock().unwrap(), [iface(Some(4), None)]);

        // Wi-Fi -> Ethernet: picked up from the change notification.
        *answer.lock().unwrap() = iface(Some(9), Some(9));
        tx.send(1).unwrap();
        settle().await;
        assert_eq!(
            applied.lock().unwrap().last(),
            Some(&iface(Some(9), Some(9)))
        );

        // Network gone: the last interface is kept instead of unbinding.
        *answer.lock().unwrap() = iface(None, None);
        tx.send(2).unwrap();
        settle().await;
        assert_eq!(applied.lock().unwrap().len(), 2);

        // A missed notification is caught by the periodic re-check.
        *answer.lock().unwrap() = iface(Some(12), Some(12));
        tokio::time::sleep(PERIODIC_RECHECK + Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(
            applied.lock().unwrap().last(),
            Some(&iface(Some(12), Some(12)))
        );
        task.abort();
    }
}
