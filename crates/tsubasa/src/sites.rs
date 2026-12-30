// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Which site a client asks for under a look, matching `relay/sites.go`.
//!
//! A look's flow begins by asking for a site by its name, for anyone on the way to
//! read. Some networks drop all that a client sends behind a name they do not let
//! through, so the client has several and leaves one that seems to be cut off.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use parking_lot::Mutex;

use crate::crypto::Psk;

/// What a client asks for that was given no name (the list of 313.91). Each serves
/// HTTP/3 and answers as the look's server does.
const SITE_NAMES: [&str; 29] = [
    "www.balenciaga.com",
    "www.beneteau.com",
    "www.bottegaveneta.com",
    "www.choicehotels.com",
    "www.concur.com",
    "www.dell.com",
    "www.etam.com",
    "www.frenchbee.com",
    "www.fullertonhotels.com",
    "www.hansgrohe.com",
    "www.hitachi-hightech.com",
    "www.intervalworld.com",
    "www.keurigdrpepper.com",
    "www.lacoste.com",
    "www.loewe.com",
    "www.maersk.com",
    "www.maxongroup.com",
    "www.moet.com",
    "www.parkhotelgroup.com",
    "www.repsol.com",
    "www.scalemates.com",
    "www.sephora.fr",
    "www.siriusxm.com",
    "www.statsperform.com",
    "www.swarovski.com",
    "www.trivago.com",
    "www.trivago.hk",
    "www.trivago.jp",
    "www.weatherford.com",
];

/// How long a name that was cut off is not asked for: the first time, when it may as
/// well have been the place, and from the second time within a day on.
const DOUBTED_FOR: Duration = Duration::from_secs(10 * 60);
const CUT_FOR: Duration = Duration::from_secs(24 * 3600);
/// Unanswered hellos for each name that was given before others get a turn.
const TRIES: usize = 3;

struct Cut {
    at: Instant,
    until: Instant,
}

#[derive(Default)]
struct Inner {
    cut: HashMap<String, Cut>,
    /// A name that may be cut off: not asked for until that is known.
    suspect: Option<String>,
    unanswered: HashMap<SocketAddr, usize>,
}

/// What is known of the names, for one outbound.
#[derive(Default)]
pub struct Sites {
    given: Vec<String>,
    inner: Mutex<Inner>,
}

impl Sites {
    /// `given` is `look-name`: names by commas or spaces, or none.
    pub fn new(given: Option<&str>) -> Self {
        let given = given
            .unwrap_or_default()
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        Self {
            given,
            inner: Mutex::default(),
        }
    }

    /// The site that the next hello to `server` asks for.
    pub fn name_for(&self, psk: &Psk, server: SocketAddr) -> String {
        let inner = self.inner.lock();
        let now = Instant::now();
        let on = |name: &String| {
            inner.suspect.as_ref() != Some(name)
                && inner.cut.get(name).is_none_or(|c| c.until <= now)
        };
        let unanswered = inner.unanswered.get(&server).copied().unwrap_or(0);

        let own: Vec<&String> = self.given.iter().filter(|n| on(n)).collect();
        if !own.is_empty() && unanswered < TRIES * self.given.len() {
            return own[unanswered % own.len()].clone();
        }
        let mut all = self.given.clone();
        for name in drawn_order(psk, server) {
            if !all.iter().any(|n| n == name) {
                all.push(name.to_owned());
            }
        }
        let open: Vec<&String> = all.iter().filter(|n| on(n)).collect();
        if open.is_empty() {
            return all[unanswered % all.len()].clone();
        }
        open[unanswered % open.len()].clone()
    }

    /// A hello to `server` was answered, or was not.
    pub fn heard(&self, server: SocketAddr, answered: bool) {
        let mut inner = self.inner.lock();
        if answered {
            inner.unanswered.remove(&server);
        } else {
            if inner.unanswered.len() >= 256 {
                inner.unanswered.clear();
            }
            *inner.unanswered.entry(server).or_default() += 1;
        }
    }

    /// Has `name` not asked for until it is refused, or `None` in its place.
    pub fn suspect(&self, name: Option<&str>) {
        self.inner.lock().suspect = name.map(str::to_owned);
    }

    /// Notes that `name` was cut off while another flow to the server went on.
    pub fn refuse(&self, name: &str) {
        let now = Instant::now();
        let mut inner = self.inner.lock();
        inner.cut.retain(|_, c| now.duration_since(c.at) < CUT_FOR);
        let rest = if inner.cut.contains_key(name) {
            CUT_FOR
        } else {
            DOUBTED_FOR
        };
        inner.cut.insert(
            name.to_owned(),
            Cut {
                at: now,
                until: now + rest,
            },
        );
    }
}

/// [`SITE_NAMES`] in the order that the password draws for each server: all who come
/// there ask for the same few, and nobody else can tell which.
fn drawn_order(psk: &Psk, server: SocketAddr) -> Vec<&'static str> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, psk.as_bytes());
    let mut all: Vec<(Vec<u8>, &str)> = SITE_NAMES
        .iter()
        .map(|name| {
            let tag = hmac::sign(&key, format!("site {server} {name}").as_bytes());
            (tag.as_ref().to_vec(), *name)
        })
        .collect();
    all.sort();
    all.into_iter().map(|(_, name)| name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn psk() -> Psk {
        Psk::from_raw([7; 32])
    }

    #[test]
    fn a_client_without_a_name_asks_for_a_known_site() {
        let server: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let first = Sites::new(None).name_for(&psk(), server);
        assert!(SITE_NAMES.contains(&first.as_str()));
        assert_eq!(first, Sites::new(Some(" , ")).name_for(&psk(), server));
    }

    #[test]
    fn given_names_take_turns_before_others_do() {
        let server: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let sites = Sites::new(Some("a.test, b.test"));
        let mut asked = Vec::new();
        for _ in 0..=2 * TRIES + 2 {
            asked.push(sites.name_for(&psk(), server));
            sites.heard(server, false);
        }
        assert_eq!(asked[..4], ["a.test", "b.test", "a.test", "b.test"]);
        assert!(asked.iter().any(|n| SITE_NAMES.contains(&n.as_str())));
        sites.heard(server, true);
        assert_eq!(sites.name_for(&psk(), server), "a.test");
    }

    #[test]
    fn a_name_that_is_cut_off_is_left() {
        let server: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let sites = Sites::new(Some("a.test,b.test"));
        sites.suspect(Some("a.test"));
        assert_eq!(sites.name_for(&psk(), server), "b.test");
        sites.suspect(None);
        assert_eq!(sites.name_for(&psk(), server), "a.test");
        sites.refuse("a.test");
        assert_eq!(sites.name_for(&psk(), server), "b.test");

        // With every name cut off, one of them is still asked for.
        let one = Sites::new(Some("a.test"));
        for name in SITE_NAMES.iter().chain(&["a.test"]) {
            one.refuse(name);
        }
        assert_eq!(one.name_for(&psk(), server), "a.test");
    }
}
