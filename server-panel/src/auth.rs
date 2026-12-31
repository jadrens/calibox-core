//! Sessions and the limit on wrong passwords.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::http::{HeaderMap, header};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

pub const LIFETIME: Duration = Duration::from_secs(7 * 24 * 3600);
const WINDOW: Duration = Duration::from_secs(300);
const ATTEMPTS: u32 = 10;
const LIMIT: usize = 1000;
const COOKIE: &str = "calibox-panel";

#[derive(Default)]
pub struct Sessions {
    /// SHA-256 of the token, and when the session ends.
    open: Mutex<HashMap<[u8; 32], Instant>>,
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl Sessions {
    /// The value of `Set-Cookie`.
    pub fn open(&self, secure: bool) -> String {
        let mut token = [0; 32];
        OsRng.fill_bytes(&mut token);
        let token = URL_SAFE_NO_PAD.encode(token);
        let now = Instant::now();
        let mut open = self.open.lock().unwrap();
        open.retain(|_, end| *end > now);
        if open.len() >= LIMIT {
            open.clear();
        }
        open.insert(digest(&token), now + LIFETIME);
        cookie(&token, LIFETIME.as_secs(), secure)
    }

    pub fn check(&self, headers: &HeaderMap) -> bool {
        token(headers).is_some_and(|token| {
            let open = self.open.lock().unwrap();
            open.get(&digest(token))
                .is_some_and(|end| *end > Instant::now())
        })
    }

    pub fn close(&self, headers: &HeaderMap) -> String {
        if let Some(token) = token(headers) {
            self.open.lock().unwrap().remove(&digest(token));
        }
        cookie("", 0, false)
    }

    pub fn close_all(&self) {
        self.open.lock().unwrap().clear();
    }

    /// Counts an attempt before its password is checked, so that parallel ones count too.
    pub fn attempt(&self, from: IpAddr) -> bool {
        let from = network(from);
        let now = Instant::now();
        let mut failures = self.failures.lock().unwrap();
        failures.retain(|_, (_, start)| now.duration_since(*start) < WINDOW);
        if failures.len() >= LIMIT && !failures.contains_key(&from) {
            return false;
        }
        let (count, _) = failures.entry(from).or_insert((0, now));
        *count += 1;
        *count <= ATTEMPTS
    }

    pub fn succeeded(&self, from: IpAddr) {
        self.failures.lock().unwrap().remove(&network(from));
    }
}

/// One user can have a whole /64 of IPv6.
fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) >> 64 << 64).into()),
        ip => ip,
    }
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token).into()
}

fn cookie(token: &str, seconds: u64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{COOKIE}={token}; Path=/; Max-Age={seconds}; HttpOnly; SameSite=Strict{secure}")
}

fn token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_end_and_wrong_passwords_are_limited() {
        let sessions = Sessions::default();
        let set = sessions.open(true);
        assert!(set.contains("HttpOnly; SameSite=Strict; Secure"));
        let mut headers = HeaderMap::new();
        let pair = set.split(';').next().unwrap();
        headers.insert(header::COOKIE, format!("a=b; {pair}").parse().unwrap());
        assert!(sessions.check(&headers));
        sessions.close(&headers);
        assert!(!sessions.check(&headers));

        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        for n in 1..=ATTEMPTS {
            // Addresses of one network count together.
            assert!(sessions.attempt(ip(&format!("2001:db8::{n}"))));
        }
        assert!(!sessions.attempt(ip("2001:db8::ffff")));
        assert!(sessions.attempt(ip("2001:db8:0:1::1")));
        assert!(sessions.attempt(ip("192.0.2.1")));
        sessions.succeeded(ip("2001:db8::1"));
        assert!(sessions.attempt(ip("2001:db8::1")));
    }
}
