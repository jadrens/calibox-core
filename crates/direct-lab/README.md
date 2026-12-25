# `calibox-direct-lab`

Composable pure-userspace DPI-evasion direct outbound (`type: direct-lab`), combining ByeDPI, winws-dpi-shield, and CCS26 techniques across TCP, TLS, HTTP/1.x, and QUIC Initial packets.

When all TCP transforms are disabled, `DirectLab` returns the raw `TcpStream` so the Linux `splice(2)` zero-copy fast path stays untouched.

---

## Execution Order

### TCP Initial Payload Pipeline (`DirectLabTcpStream`)
Only the initial protocol message (one TLS ClientHello record, one plaintext HTTP/1.x header block up to 16 KiB, or the first write chunk for other TCP) is inspected and transformed; afterwards the stream transitions to zero-overhead passthrough mode.

1. **TLS ClientHello** (`0x16 0x03 0x00..=0x04 ... 0x01`):
   `tls-record-clienthello-split` → `tcp-split` / `tcp-oob`
2. **Plaintext HTTP/1.x** (`GET`/`POST`/`PUT`/`DELETE`/`HEAD`/`OPTIONS`/`PATCH`/`CONNECT`):
   `http-host-evasion` → `http-crlf-prefix` → `tcp-split` / `tcp-oob`
3. **Other TCP**:
   `tcp-split` (numeric / `mid` / `random` offsets) and/or `tcp-oob` on the initial write chunk; protocol-specific positions (`sni-*`, `host-*`, `extensions*`, `sub-header`) safely fall back to passthrough.

### QUIC Initial Pipeline (`QuicTransformAssociation`)
Applied only to QUIC v1/v2 Initial packets (UDP); all other datagrams pass through untouched.

The packet is decrypted, its CRYPTO frames are changed by `quic-crypto-split` **or** `quic-crypto-bogus-frame`, and it is encrypted again. The CRYPTO data itself stays the same.

---

## Options Reference

### Shared Socket Options
- `enable-tfo`: `bool` (default `false`)
- `happy-eyeballs`: `{ enable, try-delay-ms (10..=5000), enable-prioritize-ipv6, interleave (1..=8), max-concurrent-try (1..=16) }`
- `tcp-congestion`: optional congestion control config (same schema as `direct`)

### TLS Options
- `tls-record-clienthello-split`: `{ enable (default false), position (default sni-mid), heterogeneous-version (default false), split-write (default true), write-delay-ms (0..=500) }`
  - Splits the ClientHello handshake payload into multiple valid TLS handshake records.
  - `heterogeneous-version: true` sets outer record version `0x0303` on the first record and `0x0301` on subsequent records.

### Plaintext HTTP Options
- `http-crlf-prefix`: `bool` or `{ enable (default true) }`
  - RFC 7230 §3.5: prepends `\r\n` if the HTTP/1.x request does not already start with `\r\n`.
- `http-host-evasion`: `{ enable (default true), mode, decoy-host (default "example.com") }`
  - `absolute-uri-decoy`: rewrites `GET /p HTTP/1.1` → `GET http://<orig_host>/p HTTP/1.1` and replaces `Host:` with `Host: <decoy-host>`.
  - `absolute-uri-empty`: rewrites to absolute URI with empty `Host:`.
  - `http10-absolute`: downgrades to `HTTP/1.0`, rewrites to absolute URI, and removes `Host`.
  - `host-tab`: formats `Host` header as `Host:\t<host>\t`.
  - `lf-only`: replaces `\r\n` header delimiters with `\n` (request body untouched).

### TCP Desync Options (Pure Userspace)
- `tcp-split`: `bool` or `{ enable (default true), position (default sni-mid), write-delay-ms (0..=500) }`
  - Sets `TCP_NODELAY` and splits the initial wire payload into multiple `write()` calls with optional delay.
  - Orthogonal to `tls-record-clienthello-split` (runs after TLS record splitting).
- `tcp-oob`: `bool` or `{ enable (default true), position (default 1), byte (default 0x61 / 'a') }`
  - Sets `TCP_NODELAY` and sends 1 urgent byte via `MSG_OOB` (Unix `libc::send`, Windows Winsock `send`) once after writing the initial prefix up to `position` (aligning with ByeDPI `-o`).
  - Gracefully skipped with a debug log on non-Unix platforms or non-`TcpStream` transports.

### `syn-bait` (Linux eBPF & Windows WinDivert, Privileged)
- `syn-bait`: `bool` or `{ enable (default true), ebpf-iface, ebpf-object, payload (tls | random | hex:<even hex>, default tls), length (1..=64, default 32), fail-open (default false) }`
  - **Linux (5.x & 6.x)**: attaches a pure-UAPI `tc/egress` eBPF program (`crates/direct-lab/bpf/syn_bait.o`, no CO-RE/BTF, no loops) to append decoy payload bytes to matching pure outbound TCP `SYN` packets and recompute L3/L4 checksums. Uses Linux 6.6+ `TCX` (`BPF_LINK_CREATE`) when available and falls back to `NETLINK_ROUTE` `clsact` + `cls_bpf` (`prio = 49152 + (pid % 10000)`, `handle = 1`). Keyed by `(src_port, dst_port, is_ipv6)` in a BPF hash map — zero `SO_MARK` / `crates/tun` interaction. Requires `CAP_BPF` + `CAP_NET_ADMIN`.
  - **Windows**: opens a per-connection `WinDivert` handle via `calibox_windows::windivert::Divert` (SHA-256 verified `WinDivert.dll` + `WinDivert64.sys` next to `calibox-core.exe`, Administrator required) filtered narrowly to `outbound`, IP family, `tcp`, `SrcPort`, `DstAddr`, `DstPort`, `Syn && !Ack && !Rst && !Fin`, and `PayloadLength == 0`. Appends decoy bytes, recomputes full L3/L4 checksums, and closes immediately upon handshake completion, failure, timeout, or cancellation. `ebpf-iface` and `ebpf-object` are Linux-only.
  - With `fail-open: true`, unavailable/unprivileged environments log a warning and fall back to normal TCP connect.
  - Mutually exclusive with `enable-tfo: true`.

### Split Positions (`position`)
Accepts a single position or a non-empty list of up to 16 positions (`tcp-oob` takes a single position):
- Numeric offset: `1..=16383`
- TLS named points: `sub-header` (`header`), `extensions` (`before-extensions`), `extensions-len`, `sni-start` (`sni`), `sni-mid`, `midsld`, `sni+N` / `sni-N` / `N+s`, `extensions+N` / `extensions-N` / `N+e`
- HTTP named points: `host-start` (`host`), `host-mid`, `midsld`
- Generic points: `mid` (`half`), `random`

### QUIC Options
- `quic-crypto-split`: `{ enable (default false), position (default sni-mid), leading-padding (0..=512) }`
- `prefer-quic`: `bool` or `{ enable, tcp-delay-ms (0..=2000, default 200) }`. The HTTP/3 check and the HTTPS record are in `crates/dns/src/quic.rs`
- `quic-crypto-bogus-frame`: `bool` or `{ enable, offset (1..=65535, default 4096), length (1..=256, default 32), padding (0..=256, default 16) }`

---

## Mutual Exclusions & Constraints
- `direct-lab` cannot specify `dialer-proxy` (it is a direct outbound, though other outbounds may reference it via `dialer-proxy`).
- `syn-bait` and `enable-tfo` are **mutually exclusive**.
- `quic-crypto-split` and `quic-crypto-bogus-frame` are **mutually exclusive**.
- `http-host-evasion` requires `mode` and a valid non-empty `decoy-host` when `enable: true`.
- `write-delay-ms` must be `<= 500`.

---

## Complete YAML Example

```yaml
outbounds:
  - name: LAB
    type: direct-lab
    enable-tfo: false
    happy-eyeballs:
      enable: true
      try-delay-ms: 250
    tls-record-clienthello-split:
      enable: true
      position: [sub-header, sni-mid]
      heterogeneous-version: true
      split-write: true
      write-delay-ms: 5
    http-host-evasion:
      enable: true
      mode: absolute-uri-decoy
      decoy-host: example.com
    http-crlf-prefix: true
    tcp-split:
      enable: true
      position: [2, host-mid]
      write-delay-ms: 5
    tcp-oob:
      enable: true
      position: 1
      byte: 97
    syn-bait:
      enable: true
      payload: tls
      length: 32
      fail-open: true
    quic-crypto-split:
      enable: true
      position: sni-mid
```
