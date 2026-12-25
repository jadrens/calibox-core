//! What carries the bytes of a protocol to its server: `tcp`, `tls`, `ws`, `wss`, `xhttp` and
//! every `adtp-*`. A protocol that uses [`Client`] and [`Server`] supports all of them.
#![forbid(unsafe_code)]
pub mod adtp;
mod client;
mod config;
mod server;
pub mod tls;
pub mod ws;
pub mod xhttp;

use std::time::Duration;

pub use client::{Client, Opened};
pub use config::{ClientTransport, OrAdtp, ServerTransport, StreamTransport, WssConfig};
pub use server::{Listener, Server};

const HANDSHAKE: Duration = Duration::from_secs(8);
