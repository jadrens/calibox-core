// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! `ext.send-earlydata`: sessions that need no handshake.
//!
//! Over a session that is up, the server gives the client a ticket: the id and a random key of a
//! session to come. The client may begin that session later with its first data packet. Each ticket
//! is good for one session, whose replay window refuses copies of its packets, so what was recorded
//! cannot be sent again. Tickets are only in memory, so that their keys are gone with them.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::RngCore;
use rand::rngs::OsRng;

use crate::crypto::{PSK_SIZE, Session};

/// The address of the stream by which a client asks for a ticket.
pub(crate) const ADDRESS: &str = "ticket:";
pub(crate) const TICKET_LEN: usize = 4 + PSK_SIZE;
/// More than one address and port each, so that a server cannot run out of memory.
const MOST: usize = 4096;
const LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// A connection that stays open gets a new ticket so often, and always has one that is good.
pub(crate) const RENEW: Duration = Duration::from_secs(12 * 3600);

/// What both ends know of the session to come.
#[derive(Clone)]
struct Terms {
    sid: u32,
    key: [u8; PSK_SIZE],
    version: u8,
    caps: u64,
    peer_caps: u64,
}

impl Terms {
    fn of(session: &Session, sid: u32, key: [u8; PSK_SIZE]) -> Self {
        Self {
            sid,
            key,
            version: session.version(),
            caps: session.negotiated_caps(),
            peer_caps: session.peer_caps(),
        }
    }

    fn session(&self, client: bool) -> Session {
        Session::without_handshake(
            &self.key,
            self.sid,
            client,
            self.version,
            self.caps,
            self.peer_caps,
        )
    }
}

/// The tickets that a server gave out and that were not used yet.
#[derive(Default)]
pub(crate) struct Tickets(Mutex<Issued>);

#[derive(Default)]
struct Issued {
    by_sid: HashMap<u32, (usize, Terms)>,
    /// The oldest first. Some may have been used.
    order: VecDeque<(u32, Instant)>,
}

impl Tickets {
    pub(crate) fn issue(&self, user_idx: usize, session: &Session) -> [u8; TICKET_LEN] {
        let mut key = [0u8; PSK_SIZE];
        OsRng.fill_bytes(&mut key);
        let Issued { by_sid, order } = &mut *self.0.lock();
        while order
            .front()
            .is_some_and(|(_, at)| order.len() >= MOST || at.elapsed() > LIFETIME)
        {
            if let Some((old, _)) = order.pop_front() {
                by_sid.remove(&old);
            }
        }
        let sid = loop {
            let sid = OsRng.next_u32();
            if sid != 0 && !order.iter().any(|(known, _)| *known == sid) {
                break sid;
            }
        };
        by_sid.insert(sid, (user_idx, Terms::of(session, sid, key)));
        order.push_back((sid, Instant::now()));

        let mut out = [0u8; TICKET_LEN];
        out[..4].copy_from_slice(&sid.to_be_bytes());
        out[4..].copy_from_slice(&key);
        out
    }

    /// Begins the session `sid` if `packet` is one of its packets. `begin` runs before anyone else
    /// learns that the ticket is used.
    pub(crate) fn redeem<T>(
        &self,
        sid: u32,
        packet: &[u8],
        begin: impl FnOnce(usize, Session) -> T,
    ) -> Option<T> {
        let mut issued = self.0.lock();
        let (user_idx, terms) = issued.by_sid.get(&sid)?;
        let user_idx = *user_idx;
        let session = terms.session(false);
        if !session.is_from_peer(packet) {
            return None;
        }
        let at = issued.order.iter().position(|(known, _)| *known == sid);
        issued.by_sid.remove(&sid);
        let (_, since) = issued.order.remove(at?)?;
        (since.elapsed() <= LIFETIME).then(|| begin(user_idx, session))
    }
}

/// What a client keeps for its next connection.
pub(crate) struct Ticket {
    terms: Terms,
    since: Instant,
    pub(crate) remote: SocketAddr,
    pub(crate) under_tcp: bool,
    /// The site that the hellos of the session asked for under a look.
    pub(crate) look_name: String,
    pub(crate) rtt: Duration,
}

impl Ticket {
    /// Takes what the server sent over `session`.
    pub(crate) fn new(
        raw: &[u8; TICKET_LEN],
        session: &Session,
        remote: SocketAddr,
        under_tcp: bool,
        look_name: String,
        rtt: Duration,
    ) -> Option<Self> {
        let (sid, key) = raw.split_first_chunk::<4>()?;
        let sid = u32::from_be_bytes(*sid);
        (sid != 0).then_some(Self {
            terms: Terms::of(session, sid, key.try_into().ok()?),
            since: Instant::now(),
            remote,
            under_tcp,
            look_name,
            rtt,
        })
    }

    pub(crate) fn is_good(&self) -> bool {
        self.since.elapsed() < LIFETIME
    }

    /// Only for one connection, as the counters of a session begin at zero.
    pub(crate) fn into_session(self) -> Session {
        self.terms.session(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CAP_PQ, CAP_RESUME, CAP_STREAM, Psk, ReplayCache, client_hello};

    #[test]
    fn a_ticket_is_good_for_one_session() {
        let caps = CAP_STREAM | CAP_PQ | CAP_RESUME;
        let psk = Psk::from_raw([7; 32]);
        let hello = client_hello(&psk, caps).unwrap();
        let (resp, server) = ReplayCache::new()
            .accept_init(&psk, &hello.bytes, caps)
            .unwrap();
        let client = hello.state.finish(&resp).unwrap();

        let tickets = Tickets::default();
        let raw = tickets.issue(3, &server);
        let remote = ([127, 0, 0, 1], 1).into();
        let ticket =
            || Ticket::new(&raw, &client, remote, false, String::new(), Duration::ZERO).unwrap();
        let client = ticket().into_session();
        assert!(
            !client.has_cap(CAP_PQ),
            "the ticket came over the upgraded session"
        );
        assert!(client.has_cap(CAP_STREAM | CAP_RESUME));

        let (_, first) = client.seal(0, b"early").unwrap();
        let mut forged = first.clone();
        *forged.last_mut().unwrap() ^= 1;
        let begin = |user, session| (user, session);
        assert!(tickets.redeem(client.id(), &forged, begin).is_none());
        let (user, server) = tickets.redeem(client.id(), &first, begin).unwrap();
        assert_eq!(user, 3);
        assert_eq!(server.open(&first).unwrap().2, b"early");
        assert!(server.open(&first).is_err());
        let (_, reply) = server.seal(0, b"reply").unwrap();
        assert_eq!(client.open(&reply).unwrap().2, b"reply");

        let (_, again) = ticket().into_session().seal(0, b"early").unwrap();
        assert!(tickets.redeem(client.id(), &again, begin).is_none());
    }

    #[test]
    fn old_tickets_make_room() {
        let caps = CAP_STREAM | CAP_RESUME;
        let session = Session::without_handshake(&[1; 32], 1, false, 2, caps, caps);
        let tickets = Tickets::default();
        for _ in 0..MOST + 10 {
            tickets.issue(0, &session);
        }
        let issued = tickets.0.lock();
        assert_eq!((issued.by_sid.len(), issued.order.len()), (MOST, MOST));
    }
}
