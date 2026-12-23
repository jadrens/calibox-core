//! Loads the eBPF TCP congestion controls (`cb_bbr*`, `cb_brutal`) and their setsockopt hook.
//!
//! The objects in `bpf/` are built from `tools/tcp-cc` with `make -C tools/tcp-cc embed`. Loading does
//! the same as `tools/tcp-cc/load.sh`, without bpftool, and leaves the same pins, so `unload.sh` and
//! `ctl.py` work on both.
#![cfg(target_os = "linux")]

mod btf;
mod load;
mod manage;
mod object;
mod sys;

pub use manage::{Status, ensure_loaded};
