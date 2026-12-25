//! TCP Fast Open (RFC 7413) between two Fake-TCP ends. The kernel has no part in it.
//!
//! A server gives every address that asks a cookie, and takes data from a SYN only with the
//! right one. Without that check, anyone could make it send handshakes to a forged address.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore;

const KIND: u8 = 34;
/// How long the server gives out one cookie. It takes it for as long again.
const COOKIE_AGE: Duration = Duration::from_secs(12 * 3600);
/// Pause after a SYN with the option got lost, doubled each time up to 64 times.
const FAILURE_PAUSE: Duration = Duration::from_secs(60);
const MAX_PATHS: usize = 256;

pub(crate) type Cookie = [u8; 8];

/// The Fast Open option of a SYN or SYN-ACK.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Tfo {
    #[default]
    None,
    /// The client asks for a cookie.
    Request,
    Cookie(Cookie),
}

/// Space that the option takes in the header, with padding.
pub(crate) const COOKIE_OPTION_LEN: usize = 12;

impl Tfo {
    /// The option as 32-bit words, and how many bytes of it count.
    pub(crate) fn encode(self) -> ([u8; COOKIE_OPTION_LEN], usize) {
        let mut out = [1; COOKIE_OPTION_LEN];
        let len = match self {
            Self::None => 0,
            Self::Request => {
                out[2..4].copy_from_slice(&[KIND, 2]);
                4
            }
            Self::Cookie(cookie) => {
                out[2..4].copy_from_slice(&[KIND, 10]);
                out[4..].copy_from_slice(&cookie);
                COOKIE_OPTION_LEN
            }
        };
        (out, len)
    }
}

/// MSS and Fast Open option among the options of a TCP header.
pub(crate) fn parse_options(mut options: &[u8]) -> (Option<u16>, Tfo) {
    let (mut mss, mut tfo) = (None, Tfo::None);
    while let [kind, rest @ ..] = options {
        let body = match (kind, rest) {
            (0, _) => break,
            (1, _) => {
                options = rest;
                continue;
            }
            (_, [len, ..]) if *len >= 2 => match rest.split_at_checked(usize::from(*len) - 1) {
                Some((body, next)) => {
                    options = next;
                    &body[1..]
                }
                None => break,
            },
            _ => break,
        };
        match (*kind, body) {
            (2, &[hi, lo]) => mss = Some(u16::from_be_bytes([hi, lo])),
            (KIND, []) => tfo = Tfo::Request,
            // Cookies of another length are not ours.
            (KIND, body) => tfo = body.try_into().map_or(Tfo::None, Tfo::Cookie),
            _ => {}
        }
    }
    (mss, tfo)
}

/// The cookies of a server.
pub(crate) struct Cookies {
    key: [u8; 32],
    since: Instant,
}

impl Cookies {
    pub(crate) fn new(now: Instant) -> Self {
        let mut key = [0; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self { key, since: now }
    }

    fn cookie(&self, client: IpAddr, age: u64) -> Cookie {
        let ip = match client {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        let mut input = [0; 24];
        input[..16].copy_from_slice(&ip.octets());
        input[16..].copy_from_slice(&age.to_be_bytes());
        let mut cookie = Cookie::default();
        cookie.copy_from_slice(&blake3::keyed_hash(&self.key, &input).as_bytes()[..8]);
        cookie
    }

    /// Whether data in the SYN may be taken, and the option for the SYN-ACK.
    pub(crate) fn check(&self, client: IpAddr, tfo: Tfo, now: Instant) -> (bool, Tfo) {
        let age = now.saturating_duration_since(self.since).as_secs() / COOKIE_AGE.as_secs();
        let current = self.cookie(client, age);
        match tfo {
            Tfo::None => (false, Tfo::None),
            Tfo::Cookie(got) if got == current => (true, Tfo::None),
            Tfo::Cookie(got) if age > 0 && got == self.cookie(client, age - 1) => {
                (true, Tfo::Cookie(current))
            }
            _ => (false, Tfo::Cookie(current)),
        }
    }
}

/// How a handshake that tried Fast Open ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The server sent a cookie. The MSS is that of its SYN-ACK.
    Cookie(Cookie, u16),
    /// The server took the data.
    Taken,
    /// The server answered, but neither took data nor sent a cookie.
    Refused,
    /// Only a SYN without the option was answered.
    Lost,
}

#[derive(Debug)]
struct Path {
    cookie: Option<(Cookie, u16)>,
    losses: u32,
    paused_until: Option<Instant>,
    used: Instant,
}

/// What a client remembers about its servers, longer than any carrier lives.
#[derive(Default)]
pub(crate) struct Paths(Mutex<HashMap<SocketAddr, Path>>);

pub(crate) static PATHS: LazyLock<Paths> = LazyLock::new(Paths::default);

impl Paths {
    /// The option for a SYN to `server`, and the largest segment that the server takes.
    pub(crate) fn offer(&self, server: SocketAddr, now: Instant) -> (Tfo, u16) {
        let mut paths = self.0.lock().unwrap();
        let Some(path) = paths.get_mut(&server) else {
            return (Tfo::Request, 0);
        };
        path.used = now;
        match path.cookie {
            _ if path.paused_until.is_some_and(|t| now < t) => (Tfo::None, 0),
            Some((cookie, mss)) => (Tfo::Cookie(cookie), mss),
            None => (Tfo::Request, 0),
        }
    }

    pub(crate) fn learn(&self, server: SocketAddr, outcome: Outcome, now: Instant) {
        let mut paths = self.0.lock().unwrap();
        if paths.len() >= MAX_PATHS
            && !paths.contains_key(&server)
            && let Some(oldest) = paths.iter().min_by_key(|(_, p)| p.used).map(|(s, _)| *s)
        {
            paths.remove(&oldest);
        }
        let path = paths.entry(server).or_insert(Path {
            cookie: None,
            losses: 0,
            paused_until: None,
            used: now,
        });
        match outcome {
            Outcome::Cookie(cookie, mss) => path.cookie = Some((cookie, mss)),
            Outcome::Taken => {}
            Outcome::Refused => path.cookie = None,
            Outcome::Lost => {
                path.paused_until = Some(now + FAILURE_PAUSE * (1 << path.losses.min(6)));
                path.losses += 1;
                return;
            }
        }
        // Asking for a cookie may work on a path that drops data, so that alone proves nothing.
        if outcome == Outcome::Taken {
            path.losses = 0;
        }
    }

    fn forget_losses(&self) {
        for path in self.0.lock().unwrap().values_mut() {
            path.losses = 0;
            path.paused_until = None;
        }
    }
}

/// The device is on another network: what got lost on the old one may work here.
pub(crate) fn forget_losses() {
    PATHS.forget_losses();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_round_trip_between_others() {
        for tfo in [
            Tfo::None,
            Tfo::Request,
            Tfo::Cookie([1, 2, 3, 4, 0, 34, 2, 255]),
        ] {
            let (option, len) = tfo.encode();
            assert_eq!(len % 4, 0);
            let options = [&[2, 4, 5, 180, 4, 2, 1, 1, 1, 3, 3, 9][..], &option[..len]].concat();
            assert_eq!(parse_options(&options), (Some(1460), tfo));
        }
        for bad in [
            &[34][..],
            &[34, 0],
            &[34, 1],
            &[34, 10, 1, 2],
            &[34, 4, 1, 2],
            &[0, 34, 2],
        ] {
            assert_eq!(parse_options(bad), (None, Tfo::None), "{bad:?}");
        }
    }

    #[test]
    fn a_cookie_belongs_to_one_address_and_one_server_and_expires() {
        let t0 = Instant::now();
        let (a, b) = (Cookies::new(t0), Cookies::new(t0));
        let (alice, bob) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        assert_eq!(a.check(alice, Tfo::None, t0), (false, Tfo::None));
        let (false, cookie) = a.check(alice, Tfo::Request, t0) else {
            panic!("a request brings no data");
        };
        assert_eq!(a.check(alice, cookie, t0), (true, Tfo::None));
        // A mapped address is the same client on a dual-stack socket.
        let mapped = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(a.check(mapped, cookie, t0), (true, Tfo::None));
        for (server, client) in [(&a, bob), (&b, alice)] {
            let (taken, fresh) = server.check(client, cookie, t0);
            assert!(!taken);
            assert_eq!(server.check(client, fresh, t0), (true, Tfo::None));
        }
        // Still good for a while after it was replaced, but not forever.
        let (true, fresh @ Tfo::Cookie(_)) = a.check(alice, cookie, t0 + COOKIE_AGE) else {
            panic!("the previous cookie is still good");
        };
        assert_ne!(fresh, cookie);
        assert!(!a.check(alice, cookie, t0 + 2 * COOKIE_AGE).0);
    }

    #[test]
    fn a_path_that_loses_the_syn_is_left_alone_for_a_while() {
        let paths = Paths::default();
        let t0 = Instant::now();
        let server = "10.0.0.1:443".parse().unwrap();
        assert_eq!(paths.offer(server, t0), (Tfo::Request, 0));
        paths.learn(server, Outcome::Cookie([7; 8], 1400), t0);
        let with_cookie = (Tfo::Cookie([7; 8]), 1400);
        assert_eq!(paths.offer(server, t0), with_cookie);
        let mut now = t0;
        for minutes in [1, 2, 4, 8, 16, 32, 64, 64] {
            paths.learn(server, Outcome::Lost, now);
            let end = now + Duration::from_secs(60 * minutes);
            assert_eq!(
                paths.offer(server, end - Duration::from_secs(1)).0,
                Tfo::None
            );
            assert_eq!(paths.offer(server, end), with_cookie);
            now = end;
        }
        paths.learn(server, Outcome::Taken, now);
        paths.learn(server, Outcome::Lost, now);
        assert_eq!(paths.offer(server, now + FAILURE_PAUSE), with_cookie);
        paths.forget_losses();
        assert_eq!(paths.offer(server, now), with_cookie);
        // A server that no longer wants it is asked again.
        paths.learn(server, Outcome::Refused, now);
        assert_eq!(paths.offer(server, now), (Tfo::Request, 0));
        for port in 0..1000 {
            paths.learn(SocketAddr::new(server.ip(), port), Outcome::Refused, now);
        }
        assert_eq!(paths.0.lock().unwrap().len(), MAX_PATHS);
    }
}
