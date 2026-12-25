# DirTLS source attribution

`src/hello.rs`, `src/splice.rs` and `src/guard.rs` are ported from the Go code of DirTLS in [jadrens/Xray-core](https://github.com/jadrens/Xray-core), a fork of [XTLS/Xray-core](https://github.com/XTLS/Xray-core) by the author of calibox-core. The dictionary in `src/tokens.rs` is copied from there.

VLESS encryption, Vision and XUDP (`src/encryption.rs`, `src/vision.rs`, `src/xudp.rs`) are written in Rust after the Go source of XTLS/Xray-core.

Xray-core is published under the Mozilla Public License 2.0 (see `LICENSE-MPL-2.0`). Here the code is distributed as part of calibox-core under the GNU General Public License, as section 3.3 of the MPL allows.
