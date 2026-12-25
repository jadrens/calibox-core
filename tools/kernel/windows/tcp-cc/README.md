# Windows WFP Multi-Option TCP Congestion Control Driver (`tcp-cc-win.sys`)

Standalone 64-bit (`x86_64`) Windows Filtering Platform (WFP) Ring-0 kernel driver providing BBRv3 (4 profiles, 24 runtime tunables, 136-byte `cbcc_opt_v2` per-socket overrides, per-path warm-start, ECN) and `cb_brutal` fixed-rate loss-compensated congestion control.

The congestion control algorithms are compiled directly and unmodified from [`../../ebpf/tcp-cc/cc.bpf.c`](../../ebpf/tcp-cc/cc.bpf.c) (`-DCBCC_CC2`) via a freestanding Windows LLP64 shim (`shim/`).

## Architecture

- **Freestanding LLP64 Model Shim** (`shim/vmlinux.h`, `shim/bpf/bpf_helpers.h`, `shim/bpf/bpf_tracing.h`, `cbcc_model.c`):
  - Maps the exact `struct tcp_sock` / `struct sock` / `struct rate_sample` fields used by `cc.bpf.c`, keeping `sk_pacing_rate` and `sk_max_pacing_rate` 64-bit (`u64`) under Windows LLP64.
  - Embeds per-flow `cbcc_sock`, `cbcc_tuning`, and `cbcc_ext` storage directly in `struct cbcc_sk_wrap` and backs `cbcc_peak` with a spinlock-protected 128-entry LRU history table.
- **WFP Ring-0 PEP & Pacing Engine** (`calibox_cc.c`, `wfp_shim.h`, `cbcc_pkt.h`):
  - Registers dynamic WFP filters (`FWPM_SESSION_FLAG_DYNAMIC`) at `INBOUND_IPPACKET_V4/V6` and `OUTBOUND_IPPACKET_V4/V6`.
  - Non-matching flows take an O(1) zero-copy `FWP_ACTION_PERMIT` fast path.
  - Opted-in flows (via `IOCTL_CBCC_SET_SOCKET` or `IOCTL_CBCC_ADD_RULE`) observe `SYN`/`SYN-ACK` untouched, buffer outbound TCP payload in a bounded chunked 4 MiB `NonPagedPoolNx` circular send buffer, feed clean cumulative credit ACKs to `tcpip.sys`, pace wire segments via a 1 ms high-resolution timer DPC (`ExSetTimerResolution`), perform SACK/RACK/RTO/TLP retransmission, and feed exact delivery-rate samples into `cc.bpf.c`.
- **Shared IOCTL ABI** (`include/cbcc_win_ioctl.h` on `\\.\CaliboxCc`):
  - Algorithms: `cb_bbr` (`0`), `cb_bbr_cons` (`1`), `cb_bbr_aggr` (`2`), `cb_bbr_insane` (`3`), `cb_brutal` (`4`).
  - IOCTLs: `SET_SOCKET`, `ADD_RULE`, `DEL_RULE`, `CLEAR_RULES`, `GET_PROFILE`, `SET_PROFILE`, `RESET_PROFILES`, `GET_STATS`, `FORGET_HISTORY`, `RELEASE_FLOWS`.
- **User-Mode Tools**:
  - `cbcc_ctl.exe`: inspect/tune all 24 profile parameters, manage rules, view stats & warm-start peaks, clear history, and release flows.
  - `cbcc_bench.exe`: TCP throughput benchmark with built-in SHA-256 verification across stock Windows, all 4 BBR profiles, `max_pacing_rate`, `cb_brutal`, per-socket `bbr-overrides`, and warm-start repeats.

## Building (Cross-Compiled on Linux with MinGW-w64)

```bash
make -j 6
make test
```

Outputs in `build/`:
- `tcp-cc-win.sys` — x86_64 Windows kernel driver (must be test-signed with `Set-AuthenticodeSignature` or `signtool` before loading on test-signing Windows).
- `cbcc_ctl.exe` — control CLI.
- `cbcc_bench.exe` — SHA-256 benchmark client.
- `model_win_test.exe` — Windows LLP64 unit test for `shim/` + unmodified `cc.bpf.c`.

## Installing & Running on Windows (Test-Signing Mode)

```powershell
# Sign with local test certificate (also updates PE CheckSum)
Set-AuthenticodeSignature -FilePath C:\calibox-test\tcp-cc\tcp-cc-win.sys -Certificate $cert -HashAlgorithm SHA256

# Load
sc.exe create CaliboxCc type= kernel binPath= C:\calibox-test\tcp-cc\tcp-cc-win.sys
sc.exe start CaliboxCc

# Inspect & tune
.\cbcc_ctl.exe show
.\cbcc_ctl.exe set aggressive warm_cwnd_cap=1024
.\cbcc_ctl.exe reset
.\cbcc_ctl.exe stats

# Graceful release & unload
.\cbcc_ctl.exe release
sc.exe stop CaliboxCc
sc.exe delete CaliboxCc
```
