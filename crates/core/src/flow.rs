use crate::{Ingress, Target};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

/// One TCP connection or UDP association: where it goes to and who asked for it.
#[derive(Debug, Clone)]
pub struct Flow {
    /// As the client asked for it. Never resolve a domain in an inbound.
    pub target: Target,
    pub origin: Origin,
}

impl Flow {
    pub fn new(target: impl Into<Target>, origin: Origin) -> Self {
        Self {
            target: target.into(),
            origin,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Origin {
    pub client: Client,
    pub ingress: Ingress,
}

/// The socket of a client. Flows of the same client can share a UDP session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Client {
    pub inbound: String,
    /// Index in the authenticated inbound account list. Never supplied by the client.
    pub user: Option<usize>,
    pub source: SocketAddr,
}

impl Origin {
    pub fn new(inbound: impl Into<String>, source: SocketAddr) -> Self {
        Self {
            client: Client {
                inbound: inbound.into(),
                user: None,
                source,
            },
            ingress: Ingress::default(),
        }
    }

    pub fn user(mut self, user: impl Into<Option<usize>>) -> Self {
        self.client.user = user.into();
        self
    }

    /// For connections that calibox makes for itself. Each is a client of its own, so that
    /// associations to the same relay do not collide in a pool.
    pub fn internal(purpose: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        Self::new(format!("{purpose}/{id}"), ([0; 4], 0).into())
    }
}
