# Calibox Windows WFP Fake-TCP Driver (`ftcp-win.sys`)

Standalone 64-bit (`x86_64`) Windows Filtering Platform (WFP) kernel callout driver, companion control CLI (`ftcp_ctl.exe`), and verification test suite (`ftcp_test.exe`) implementing the Calibox ADTP Mimic Fake-TCP wire contract.

`calibox-core` uses this driver for `adtp-ftcp` when `ftcp-win.sys` lies next to `calibox-core.exe`: it creates and starts the service `CaliboxFtcp` by itself, and falls back to WinDivert if Windows does not load the driver. The driver has no signature from Microsoft, so it needs test signing and is not part of the release packages.

## Protocol Contract

Compatible with Linux `tools/kernel/ebpf/adtp-mimic/adtp_mimic.c` and `crates/adtp/src/carrier/mimic.rs`:

- **Outbound (`FWPM_LAYER_OUTBOUND_IPPACKET_V4/V6`)**:
  - Intercepts UDP packets sent from a registered local source port (`port_bitmap` O(1) lock-free lookup).
  - Matches the 12-byte Mimic TX envelope at UDP payload start: `"MM"` + `(0x80 | header_len)` (`20..=60`, multiple of 4) + `tcp_flags` + `seq_be32` + `ack_be32` + optional TCP options (`header_len - 20` bytes) + payload.
  - Copies the full L3 packet into a fresh `NonPagedPoolNx` buffer (never mutating original shared NBL MDLs), rewrites `UDP -> TCP` with `window = 65535` and exact RFC 793/8200 TCP checksum, injects via `FwpsInjectNetworkSendAsync0`, and blocks+absorbs the original NBL.
  - Plain UDP packets (without `"MM"` + `0x80`) on registered ports pass through untouched (`tx_udp_passthrough` counter), preserving `allow-udp-fallback`.
  - Loopback packets (`FWP_CONDITION_FLAG_IS_LOOPBACK`) where both `sport` and `dport` have `CBFTCP_F_LOOPBACK` also run symmetric `TCP -> UDP("MM")` conversion before reinjection so `127.0.0.1` and `[::1]` self-tests work with zero kernel TCP RSTs.
- **Inbound (`FWPM_LAYER_INBOUND_IPPACKET_V4/V6`)**:
  - Intercepts incoming TCP packets destined to a registered local port **before** `tcpip.sys` TCP state processing (guaranteeing **0 kernel TCP RSTs**).
  - Retreats the `NET_BUFFER` start by `inMetaValues->ipHeaderSize`, copies the L3+L4 packet into a fresh `NonPagedPoolNx` buffer, immediately restores the original `NET_BUFFER` start via `NdisAdvanceNetBufferDataStart`, rewrites `TCP -> UDP("MM", doff_bytes without 0x80)` with a valid nonzero RFC 768/8200 UDP checksum (`0 -> 0xFFFF`), injects via `FwpsInjectNetworkReceiveAsync0`, and blocks+absorbs the original TCP packet.

## Control Device & IOCTL ABI (`include/cbftcp_ioctl.h`)

- Kernel device: `\Device\CaliboxFtcp` / `\DosDevices\CaliboxFtcp`
- User-mode path: `\\.\CaliboxFtcp`, for administrators only
- IOCTLs:
  - `IOCTL_CBFTCP_ADD_PORT`: `{ uint16_t port; uint16_t flags; }` (`CBFTCP_F_IPV4=1`, `CBFTCP_F_IPV6=2`, `CBFTCP_F_LOOPBACK=4`, `CBFTCP_F_PERSIST=8`, max 64 ports). Non-persistent ports are owned by the opening `FILE_OBJECT` and automatically removed on `IRP_MJ_CLEANUP` (even on process crash). Duplicate ports fail with `STATUS_ADDRESS_ALREADY_EXISTS`.
  - `IOCTL_CBFTCP_REMOVE_PORT`: `{ uint16_t port; uint16_t reserved; }`.
  - `IOCTL_CBFTCP_GET_STATS`: returns active port list + atomic 64-bit counters.
  - `IOCTL_CBFTCP_CLEAR_ALL`: clears all persistent ports.

## Cross-Compilation (Linux -> Windows x86_64 via MinGW-w64)

```bash
make
```

> Note: `ftcp-win.sys` is intentionally linked as a non-PnP native kernel driver (`-Wl,--subsystem,native -Wl,--dynamicbase -Wl,--nxcompat`, without `-Wl,--wdmdriver`) so `ntoskrnl` marks it `DRVO_LEGACY_DRIVER` and `sc.exe stop CaliboxFtcp` cleanly invokes `DriverUnload`.

Outputs in `build/`:
- `build/ftcp-win.sys`
- `build/ftcp_ctl.exe`
- `build/ftcp_test.exe`

## Signing, Loading & Testing on Windows 11 (Test-Signing Enabled)

1. Enable test-signing (once, requires reboot):
   ```powershell
   bcdedit /set testsigning on
   ```
2. Sign `ftcp-win.sys` (also updates the mandatory PE CheckSum):
   ```powershell
   Set-AuthenticodeSignature -FilePath C:\path\ftcp-win.sys -Certificate $cert -HashAlgorithm SHA256
   ```
3. Install and start the kernel service:
   ```cmd
   sc.exe create CaliboxFtcp type= kernel binPath= C:\path\ftcp-win.sys
   sc.exe start CaliboxFtcp
   ```
4. Control and test:
   ```cmd
   ftcp_ctl.exe stats
   ftcp_ctl.exe add 38401 --v4 --v6 --persist
   ftcp_ctl.exe remove 38401
   ftcp_test.exe selftest
   ftcp_test.exe wire 192.168.122.100 38401 192.168.122.1 38402
   ```
5. Stop and uninstall:
   ```cmd
   sc.exe stop CaliboxFtcp
   sc.exe delete CaliboxFtcp
   ```
