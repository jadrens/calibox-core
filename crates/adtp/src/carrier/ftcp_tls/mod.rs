//! Chrome TLS 1.3 wire disguise (`adtp-ftcp-tls`) for Fake-TCP.

pub(crate) mod client;
pub(crate) mod handshake;
#[cfg(any(target_os = "linux", test))]
pub(crate) mod probe;
pub(crate) mod refill;
#[cfg(target_os = "linux")]
pub(crate) mod server_linux;
pub(crate) mod veil;

pub(crate) fn fuzz_entry(data: &[u8]) {
    veil::fuzz_entry(data);
    handshake::fuzz_entry(data);
}
