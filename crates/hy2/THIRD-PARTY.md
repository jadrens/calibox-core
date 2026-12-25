# HY2 source attribution

The congestion adapter, BBR sender and tests under `src/congestion` and `src/congestion.rs`, and the QUIC ClientHello plan in `src/chrome.rs` are adapted from [xray-rust, xray-transport](https://github.com/aimalygin/xray-rust/tree/06ad5e23e60da92c7c5e1b12a40baa71de5a05fa/crates/xray-transport/src), revision `06ad5e23e60da92c7c5e1b12a40baa71de5a05fa`. The original files are `quic_congestion.rs`, `quic_congestion/bbr.rs`, its submodules and `chrome_parrot.rs`. The originals are published under the Mozilla Public License 2.0 (see `LICENSE-MPL-2.0`).

The values of that ClientHello and its transport parameters moved to the `calibox-chrome-quic` crate, whose `THIRD-PARTY.md` covers them.

calibox-core selects the controller directly at connection creation, retains the stock BBR factory for standard and uses Rust random shuffling for the TLS extension order. The reference trace harness and unrelated protocols are omitted.

`src/dispatch.rs` is adapted from `h3-quinn` in [hyperium/h3](https://github.com/hyperium/h3), published under the MIT License (see `LICENSE-MIT-h3`).

All other files in this crate are calibox-core's own work and follow the license of the repository.

Here all of these files are distributed as part of calibox-core under the GNU General Public License. The notices of the original authors stay in place.
