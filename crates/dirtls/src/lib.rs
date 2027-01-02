//! VLESS with dirtls splice and automatic REALITY/Vision fallback.
#![forbid(unsafe_code)]
mod adtp_udp;
mod block;
pub mod carrier;
mod config;
#[cfg(test)]
mod direct_tests;
#[cfg(test)]
mod early_close_tests;
mod encryption;
#[cfg(test)]
mod encryption_tests;
mod fallback;
#[cfg(test)]
mod fallback_tests;
mod flight_recorder;
mod guard;
mod hello;
mod http_target;
#[cfg(test)]
mod http_target_tests;
mod io;
mod mlkem_seed;
mod names;
mod outbound;
mod probe;
mod proxy_protocol;
mod relay;
mod server;
mod side;
#[cfg(test)]
mod side_tests;
mod splice;
#[cfg(test)]
mod splice_tests;
#[cfg(test)]
mod standard_tests;
#[cfg(test)]
mod tests;
mod transport;
#[cfg(test)]
mod upgrade_tests;
mod vision;
mod vless;
mod xudp;

use std::time::Duration;

pub use config::{Inbound, Proxy};
pub use outbound::Outbound;
pub use server::Server;

pub(crate) const HANDSHAKE: Duration = Duration::from_secs(8);

pub(crate) use outbound::{OutboundMode, RealityClient, RealityOutbound};
#[cfg(test)]
pub(crate) use probe::record;
pub(crate) use probe::{Guards, TargetTemplateCache};
pub(crate) use relay::{ActivityIo, HalfCloseActivity, join_half_close};
pub(crate) use server::{Cover, RealityServer, ServerMode, User};

#[doc(hidden)]
pub mod fuzz {
    use super::*;
    use std::{
        collections::HashMap,
        future::Future,
        io::Cursor,
        task::{Context, Poll, Waker},
    };
    use x25519_dalek::StaticSecret;

    fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => None,
        }
    }

    pub fn fuzz_wire(data: &[u8]) {
        let _ = hello::extract_sni(data);
        let _ = hello::extract_alpns(data);
        let _ = hello::check_server_hello(data);
        if let Ok(parsed) = hello::Hello::parse(data) {
            let _ = parsed.encode();
        }
        let _ = guard::classify(data);
        let _ = probe::server_flight1_complete(data);
        let _ = vless::decode_addons(data);
        if let Some(name) = names::decode(data) {
            let _ = names::encode(&name, &mut [0; 64]);
        }

        if let Ok(id) = splice::Identity::new(
            "www.example.com".to_owned(),
            "fuzz-splice-secret".to_owned(),
            "00000000-0000-0000-0000-000000000001".to_owned(),
        ) {
            let sk = StaticSecret::from([7u8; 32]);
            let members = HashMap::from([(id.user, id.member(0))]);
            let _ = id.open(data, &sk, &members);
            let _ = id.matched_cover(data);
        }

        let mut rec_plain = vision::Records::default();
        rec_plain.scan(data, false);
        let _ = rec_plain.boundary();

        let mut rec_cipher = vision::Records::default();
        rec_cipher.scan(data, true);
        let _ = rec_cipher.boundary();

        for response in [false, true] {
            let mut reader = vision::Reader::new(data, [0u8; 16], response);
            for _ in 0..8 {
                match poll_once(reader.read()) {
                    Some(Ok(Some(_))) => {}
                    _ => break,
                }
            }

            let stream = vless::VlessStream::raw(Box::new(Cursor::new(data.to_vec())));
            let mut xudp = vless::Xudp::new_raw(stream, response);
            for _ in 0..8 {
                match poll_once(xudp.receive_frame()) {
                    Some(Ok(_)) => {}
                    _ => break,
                }
            }
        }

        if let Ok(s) = std::str::from_utf8(data) {
            let _ = splice::validate(s, 443);
            let _ = splice::key(s);
            let _ = encryption::ClientInstance::parse(s);
            let _ = encryption::ServerInstance::parse(s);
            let rules: Vec<String> = s.lines().take(16).map(str::to_owned).collect();
            let _ = vision::Seed::with_scheme(rules).checked();
        }
    }
}
