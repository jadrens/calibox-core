---
title: ADTP
sidebar_position: 1
section: wrapper
---

# ADTP

## Definition

ADTP (Adaptive Datagram Transport Protocol, `calibox-adtp`) is a low-latency multiplexed transport. It targets links with high packet loss, burst reordering, long fat networks (LFN), and UDP QoS shaping.

- The base header is fixed at 10B. Handshake, negotiation, and auth fields are carried in optional TLVs, so data packets have no extension overhead.
- The LSB of `conn_id` (`cid & 1`) selects FEC mode (`mode: fec`) or pure retransmission mode (`mode: retransmit`). The two modes share no state.
- The data plane is not encrypted by default. This avoids double encryption and 16B tags under `ss2022` / `vless`. An optional PSK adds a 16B BLAKE3 keyed MAC to the handshake TLVs.
- There is no head-of-line blocking. The outer Fake-TCP layer only advances `seq`/`ack`, and the kernel never reorders the stream.

## Wire Format & Encapsulation

![ADTP wire format and carriers](/diagrams/en/adtp-wire.svg)

| Field | Width | Description |
| --- | :---: | --- |
| `ver` | `4b` | Version of this header, currently `2` |
| `pkt_type` | `3b` | Packet type |
| `ext` | `1b` | `1` appends `ext_len(2B)` + `[len(2B) \| type(2B) \| data]` TLVs. `0` on the data path |
| `flags` | `6b` | Header flags |
| `chk2` | `2b` | 2-bit XOR-fold checksum over the first 14 bits (seed `0x01`). Invalid packets are dropped |
| `conn_id` | `32b` | Connection ID. `& 1 == 0` is FEC, `& 1 == 1` is retransmit |
| `packet_number` | `32b` | Monotonic packet number |

A packet payload carries one or more back-to-back frames using QUIC-style 1/2/4/8-byte variable-length integers (RFC 9000 §16). Every frame sets `FLAG_ACK_ELICITING` unless marked non-ACK-eliciting below, and retransmit mode (`cid & 1 == 1`) rejects FEC-only frames:

| Type | Frame | Mode | Purpose |
| :---: | --- | :---: | --- |
| `0x00` | `PADDING` | Both | Zero-byte padding (such as `PING + PADDING` for DPLPMTUD); consecutive `0x00` bytes are skipped in bulk. Non-ACK-eliciting |
| `0x01` | `PING` | Both | Keepalive, RTT sampling on receive-only paths, DPLPMTUD and dead-path probing |
| `0x02` | `STREAM` | Both | Multiplexed reliable stream data and `FIN` (`fin`, `stream_id`, `offset`, `len`, `data`) |
| `0x03` | `STREAM_RESET` | Both | Aborts the send direction of `stream_id` with `error_code` and `final_size`, returning connection-level receive window credit |
| `0x04` | `DATAGRAM` | Both | Unreliable datagram without head-of-line blocking (`len`, `data`); never retransmitted by ARQ |
| `0x05` | `WINDOW_UPDATE` | Both | Flow-control receive window credit (`stream_id == 0` for the connection window, `> 0` for one stream, `max_offset`) |
| `0x06` | `PATH_CHALLENGE` | Both | 8-byte path validation challenge for multi-socket setup, port hopping and recovery after an out-of-window `RST` |
| `0x07` | `PATH_RESPONSE` | Both | Echoes the 8-byte `PATH_CHALLENGE` payload to complete bidirectional path validation |
| `0x08` | `CLOSE` | Both | Closes the connection with `error_code` and a UTF-8 `reason` |
| `0x09` | `RETX_ACK` | `retransmit` only | Retransmit-mode acknowledgement (`largest_acked`, `ack_delay_us`, `recv_ranges`). Non-ACK-eliciting |
| `0x0A` | `FEC_ACK` | `fec` only | Reports physical `recv_ranges`, recovered `fec_ranges`, and how many useful pieces of each unfinished stripe have arrived. Non-ACK-eliciting |
| `0x0B` | `FEC_REPAIR` | `fec` only | GF(2⁸) random linear combination repair packet over `first_sn .. first_sn + len` (`seed` and encoded payload) |
| `0x0C` | `DIAL_UPDATE` | `fec` only | Runtime `dial` update (`seq: u32`, `dial: i8` in `-100..=100`) |
| `0x0D` | `STOP_SENDING` | Both | Tells the peer that `stream_id` is no longer read (for example after dropping a stream handle or refusing streams past `max-streams`, carrying `error_code`); the peer aborts its send side and answers with `STREAM_RESET` (`0x03`) carrying `final_size` so connection-level flow-control credit is not leaked |
| `0x0E` | `FEC_FEEDBACK` | `fec` only | Requests `needed` fresh repair combinations over `first_sn .. first_sn + len` when burst or tail loss exceeds proactive repairs. Non-ACK-eliciting |
| `0x11` | `FEC_SOURCE` | `fec` only | Marks an FEC-protected source packet and carries its per-direction source symbol number `sn` (counting from `0`) |
| `0x12` | `STRIPE` | `fec` only | One piece of stream data: `stripe`, its `index` within the stripe, the length of the previous stripe `length_before`, and the frames themselves |
| `0x13` | `STRIPE_REPAIR` | `fec` only | A random linear combination over GF(2⁸) of all pieces of one stripe |
| `0x14` | `STRIPE_SKIP` | `fec` only | The sender gives up on stripes, and the receiver stops waiting for them |

Fake-TCP data packets always use `Data Offset = 5`, a 20B header without the TCP Timestamp option. `adtp-ftcp` prefixes each packet with `[u16 be_len]` to withstand NAPI GRO coalescing; [`adtp-ftcp-tls`](#the-disguise-of-adtp-ftcp-tls) uses a 5B TLS 1.3 application-data record header `0x17 0x03 0x03 || u16 be_len` (3 extra bytes deducted from MTU).

| Carrier | Outer Proto | Overhead (v4 / v6) | Privileges & Platform | RST Prevention |
| --- | --- | :---: | --- | --- |
| `adtp-udp` | UDP (`17`) | `28B / 48B` | Unprivileged, cross-platform | The kernel TCP stack is not involved |
| `adtp-udp-obfs` | UDP (`17`) | `40B / 60B` | Unprivileged, cross-platform | The kernel TCP stack is not involved |
| `adtp-udp-quic` | UDP (`17`) | Up `37B / 57B`, down `29B / 49B` | Unprivileged, cross-platform | The kernel TCP stack is not involved |
| `adtp-ftcp`, `driver` | Fake-TCP (`6`) | `42B / 62B` | `CAP_BPF` + `CAP_NET_ADMIN`, Linux 5.10+; or a Windows administrator | `XDP`/`TCX` rewrites packets back to UDP before the stack. For Windows see [Windows driver](#windows-driver) |
| `adtp-ftcp`, `tun` | Fake-TCP (`6`) | `42B / 62B` | `CAP_NET_ADMIN` + `/dev/net/tun`, Linux | Isolated subnet + `nf_tables` NAT |
| `adtp-ftcp`, `raw` | Fake-TCP (`6`) | `42B / 62B` | `CAP_NET_RAW` + `CAP_NET_ADMIN`, Linux 5.12+ | One `nf_tables` rule drops kernel RSTs from the port |
| `adtp-ftcp-tls` | Fake-TCP (`6`) | `45B / 65B` | Servers: Linux `raw` only; clients: same modes as `adtp-ftcp` | Servers complete the 3-way handshake in the kernel and take over with `SO_ATTACH_FILTER` + `TCP_REPAIR`; clients match their chosen `ftcp-mode` |

## Handshake & Lifecycle

![ADTP handshake and dual-mode isolation](/diagrams/en/adtp-lifecycle.svg)

1. `adtp-ftcp` starts with a Fake-TCP 3-way handshake. `SYN` and `SYN+ACK` are 32B each and carry no TS. The final `ACK|PSH` has a 20B header and carries the `CLIENT_HELLO`.
2. The server checks for replays. It verifies `|server_now_ms - client_ts_ms| <= replay-window-ms` (default `30000 ms`) and deduplicates `client_nonce`. After a replay, a clock difference or with a full nonce cache, it answers with a stateless `RETRY`, and the client tries again, which takes one more RTT. If a lost `CLIENT_HELLO` is sent again, the server repeats the same `SERVER_HELLO`.
3. `PING` frames advance `tcp.seq`/`ack` after `keepalive-interval-sec` (default `15s`). An out-of-window RST triggers `PATH_CHALLENGE` or a rebuild of the outer 4-tuple. `conn_id` is preserved.
4. Kernel state is cleaned up after a crash. The `driver` mode detaches through its `BPF_LINK_CREATE` fd (Linux 6.6+). The `tun` mode and The `raw` mode drop their tables through `NFT_TABLE_F_OWNER`.

### Detecting a Dead Connection

A server that restarted does not know its old connections and silently drops their packets, because any answer would show a prober that something listens there. The client finds out by asking:

1. When its packets get no answer, the client sends two more `PING` frames within about 1 second. On paths with a high RTT it waits longer, up to 5 seconds.
2. If there is still no answer, new streams use a new connection. The client also sends a `CLIENT_HELLO` with the old connection ID and the `CHECK_ONLY` extension. It passes the same authentication and replay checks as any handshake. The server stays silent if it knows the ID. Otherwise it answers, without opening a connection.
3. The answer closes the old connection, and its streams fail at once. The old connection is also closed if a new one works while the old one still gets no answer.

While the server cannot be reached at all, nothing is closed. An outage of a few seconds therefore does not affect open streams, until `idle-timeout-sec` ends them. When the network of the device changes, the client checks all connections at once.

An `adtp-ftcp` client in `tun` mode with a fixed interface name or address can only have one connection. It closes that connection after 10 seconds without an answer.

### Data in the First Flight (0-RTT)

When a new connection is needed, a flow joins it before the handshake is complete, and several flows share one handshake. Some data goes out right behind the `CLIENT_HELLO`, so the first visit to a website takes as many round trips as one over an open connection:

| First visit, until the first answer of the target | Without early data | With early data |
| --- | :---: | :---: |
| `adtp-udp`, `adtp-udp-obfs` | 2 RTT | 1 RTT |
| `adtp-udp-quic` (early data is off by default, and the first connection never sends it) | 2 RTT | 1 RTT |
| `adtp-ftcp`, `adtp-ftcp-tls` (with the Fake-TCP handshake; early data is off by default on `adtp-ftcp-tls`) | 3 RTT | 2 RTT |

[TCP Fast Open](#tcp-fast-open) saves one more round trip with `adtp-ftcp` and `adtp-ftcp-tls`.

Someone could record this data and send it again, so only the following goes out early, in at most 10 packets:

- Streams that start with a TLS `ClientHello`. Whoever repeats one cannot continue that TLS handshake.
- UDP datagrams. UDP applications have to cope with duplicates anyway.

Everything else waits for the handshake, such as a plain HTTP request. Protocols in which the server speaks first (SSH, SMTP) are not affected.

The server recognizes replays by their `client_nonce`. After a restart it does not know what it received before, so it refuses early data for `replay-window-ms`. The client then sends it again after the handshake. Nothing is lost or duplicated. Servers that share a PSK do not know each other's nonces, so a recorded first flight can be replayed once to another one. If you cannot accept that, turn off [`allow-zero-rtt`](#server-configuration) on the servers.

The client tells applications that they are connected before the handshake is complete. If the server cannot be reached, they see a connection that breaks. Later flows wait for the result of the handshake until it works again. Early data is only for the first connection of a pool. While another one is open, a flow that needs a new connection waits for the handshake, so that it can still use the open one if the handshake fails.

### TCP Fast Open

`adtp-ftcp` and `adtp-ftcp-tls` start with a Fake-TCP handshake. With `tfo: true` on both ends, the `CLIENT_HELLO` and the first data travel inside the `SYN`. The option is off by default. For `adtp-ftcp`, Calibox implements it by itself, so the kernel setting `tcp_fastopen` has no effect on it. Servers with `adtp-ftcp-tls` use the kernel for it, see [below](#tfo-with-adtp-ftcp-tls).

Round trips with `adtp-ftcp`:

| First visit, until the first answer of the target | Default | `tfo` |
| --- | :---: | :---: |
| UDP datagrams, or a TLS `ClientHello` of up to 1100 bytes | 2 RTT | 1 RTT |
| A larger TLS `ClientHello` | 2 RTT | 2 RTT |
| Other data, such as plain HTTP requests and SSH | 3 RTT | 2 RTT |

Current browsers use a post-quantum key exchange by default. Their `ClientHello` has about 1.5–1.8 KB and does not fit into one `SYN`, so opening a website takes as many round trips as before. The server does learn the target address earlier and can start to connect to it.

It works like RFC 7413:

- On the first connection, the client asks for a cookie in the `SYN` and sends no data in it. The server computes the cookie from the IP address of the client with a random key. Someone who forges a source address therefore cannot make the server send data to others.
- Cookies are kept in memory. After a restart of the server or a change of the client's IP address, the old cookie is no longer valid. The data then follows after the `SYN+ACK`, which brings a new cookie.
- If the `SYN` gets no answer, the client sends one without the option within 250 milliseconds. If only that one is answered, the path may drop such packets, and the client does not try again for 1 minute. This time doubles with each further failure, up to about 1 hour. The client tries again when the network of the device changes.
- The `SYN` waits up to 10 milliseconds for the first data of the application.

A `SYN` with data is uncommon on the internet. Some firewalls drop or log it.

#### `tfo` with `adtp-ftcp-tls`

On the server, the kernel gives out the cookies and accepts a `SYN` with data. It has to be allowed to. Otherwise the server logs a warning at startup, and connections work but save no round trip:

```bash
sysctl -w net.ipv4.tcp_fastopen=3
```

The setting also applies to IPv6. Only the server needs it.

| First visit, until the first answer of the target | Default | `tfo` |
| --- | :---: | :---: |
| No early data | 3 RTT | 2 RTT |
| [`send-earlydata: true`](#data-in-the-first-flight-0-rtt), up to about 600 bytes of first data | 2 RTT | 1 RTT |
| `send-earlydata: true`, more first data | 2 RTT | 2 RTT |

The `ClientHello` has to leave room for data. Inside a `SYN` it therefore **uses X25519 only, without a post-quantum key exchange**. The PSK is still mixed into the session keys, so breaking X25519 later does not help anyone who does not know the PSK. Such a `ClientHello` takes about 730 bytes and differs from that of current Chrome versions, and Chrome does not send data in a `SYN` either. Leave `tfo` off if the disguise matters most. Connections without a cookie are not affected and use the full `ClientHello`.

## Core Mechanisms

**FEC mode** (`cid & 1 == 0`, default) sends streams in coded stripes. A new repair takes the place of a lost packet. Only when many are lost at once are some sent again. `DATAGRAM` is protected by repairs over a sliding window and is not resent either. Acknowledgements use `FEC_ACK`. This mode has its own rate control and does not use the algorithms of `congestion`. While nothing is lost, streams get no repairs and datagrams only a few.

**Coded stripes.** The sender groups consecutive packets with stream data into a stripe of about half a round trip, between 64 and 255 packets. A repair is a random linear combination of all packets of the stripe, and any repair can stand in for any lost packet.

- `FEC_ACK` tells how many useful pieces of each stripe have arrived. From this the sender knows how many are missing, without having to know which.
- The number of repairs follows from the loss rate and the binomial distribution. While more data is waiting, the sender adds the average number, and the next round fills what is still missing. At the end of the data it adds more, so that the chance of falling short is below 1%.
- If a stripe lost more than 16 packets, those beyond that are sent again as they were. Rebuilding one takes work on the whole stripe, and rebuilding many would hold up a slow receiver.
- When no data comes for about an eighth of a round trip, an unfinished stripe ends early and its repairs are sent.

**Rate control of FEC mode.** The sender measures the bandwidth that arrives, sends at that rate, and keeps about two round trips of data in flight at most. Random loss does not lower the rate.

1. Start: the rate grows about 2.8 times per round trip until the bandwidth stops growing or a queue builds up. With a round-trip time above 100 ms, a queue first slows the growth to about 1.4 times, and only one that does not go away ends the start, because a receiver that is slow for a moment looks like a queue too. If clearly more packets get lost once there is a queue, the start ends at once.
2. Steady: the sender follows the measured bandwidth. Every 2.5 seconds it tries 25% more for a short time. It goes on as long as all that is added arrives, else it slows down to drain the queue. If a queue ended the startup, the first try comes after 3 round trips: a receiver that is slow for a moment looks like a queue too.
3. If a higher rate causes more loss, the extra loss counts as congestion and is not made up for with more packets. When the last 8 round-trip samples all show a queue, the sender slows down. Round trips that jump up and down are jitter and do not count as a queue. Packets that merely arrive late do not count as lost.

**Receive windows.** A window limits how much the peer may send that nobody has read yet. `perf.conn-window` and `perf.stream-window` are where it starts. It grows for a fast reader, up to 32 MiB for a stream and 64 MiB for the connection. Presets that start small have lower limits.

1. If the connection can grow to 64 MiB, the side that opens a stream offers a window of up to 16 MiB for it at once, and at least 32 MiB for the connection. A download over a long line does not have to wait for the window to grow. The other side offers the same after it has read some data, as most requests are small. With `sockets` above 1, windows start small and grow step by step, because the sender first has to learn the rate of every route.
2. Unread data counts against the window of the connection. A stream gets at most a part of what the others leave, so streams that nobody reads, such as paused videos, cannot use it up and stall the rest.
3. Of a stream without new reads for 2 seconds, only data that has arrived and is unread counts. Idle streams take no share.

**Repairs for datagrams.** Every protected packet has its own sequence number in each direction. It starts at 0, rises by one, and is sent in the encrypted part. A repair packet combines a run of these packets and states its first number and length in full, so reordering, duplicates and lost repairs cannot shift the window. Sending a repair does not clear the window. Repairs overlap, so a loss that one cannot cover can be recovered by the next. The window holds about half a round trip of packets, between 8 and 64. When the flow pauses, a short timer sends a repair for the last packets. The long-term share of repairs stays within the configured redundancy.

The outbound datagram queue of each connection follows `perf.conn-window` (at least 1 MiB, with the packet limit scaled at one packet per 256 bytes: 1 / 4 / 16 MiB and 4,096 / 16,384 / 65,536 packets across the three presets). Timing starts once the connection is established, dropping datagrams that wait longer than `max(500 ms, 2 × srtt)`; during the handshake only the byte and packet limits apply. When a limit is reached, the oldest datagrams are dropped first so newer ones go out. Datagrams are sent ahead of streams, while streams keep a floor of about one eighth when both are waiting.

**Retransmit mode** (`cid & 1 == 1`) allocates no FEC state. It uses `RETX_ACK` and RACK-TLP. Available congestion controllers: `bbr3`, `copa`, `brutal-guarded`, `brutal`.

**`adtp-udp-obfs`** scrambles the whole datagram with `obfs-password`. Plain `adtp-udp` shows the ADTP header, which is easy to recognise. ADTP and the protocol inside it do not change.

| Field | Length | Description |
| --- | :---: | --- |
| `salt` | `8B` | Random for every datagram |
| `check` | `4B` | Zeros before encryption. Shows whether the sender knows the password |
| ADTP packet | unchanged | Encrypted together with `check` by AES-128-CTR. The key is derived from the password, and the first counter block is `salt` and 8 zero bytes |

Each datagram grows by 12B, and the usable MTU shrinks by the same amount.

- No byte of the datagram is constant, and the ADTP header cannot be seen without the password.
- Random data and datagrams made with a wrong password are dropped. The server does not answer them.
- The server may still answer someone who records a real handshake and sends it again.
- Packet sizes, timing, ports and traffic volume are not hidden. A fully random UDP flow is itself unusual, and some networks slow it down or block it.
- Scrambling does not detect tampering, and all users share the password. Set `cipher` or use an inner protocol with its own encryption when you need secrecy.

The format is not compatible with Salamander of Hysteria 2. Salamander repeats a 32B key inside a datagram, so equal parts of the content still show a pattern.

**`adtp-ftcp` with `driver`** rewrites headers in place with eBPF. Because `8B udphdr + 12B mimic_hdr == 20B tcphdr`, `bpf_skb_adjust_room` is not needed. The network interface must have Ethernet headers. On TUN, WireGuard and PPP interfaces the carrier refuses to start; use `raw` there. This carrier forces `SO_NO_CHECK` and `IP_PMTUDISC_PROBE` (`DF=1`).

**`adtp-ftcp` with `tun`** creates a `/30` TUN (`100.127.x.1/30`). `.1` belongs to the kernel and `.2` to the userspace Fake-TCP stack. IPv6 works the same way, with a random unique local `/126` and an `ip6` table of its own. While it runs, forwarding is on for the families in use, and interfaces with `accept_ra` set to `1` have it at `2`, which keeps IPv6 default routes from router advertisements. These settings are restored on exit. `DNAT`/`MASQUERADE` rules are applied over Netlink with `nf_conntrack_tcp_be_liberal = 1`.

**`adtp-ftcp` with `raw`** sends and receives complete TCP packets in userspace. It loads no eBPF program, creates no interface and changes no sysctl.

- Packets are sent with `DF=1` through a raw socket that includes the IP header. They are received through a raw socket with a BPF port filter. Both directions are batched.
- A TCP socket that does not listen reserves the local port.
- The kernel has no matching TCP connection and answers with an `RST`. One `nf_tables` rule drops only the RSTs sent from this port. On a client, it is also limited to the peer address. Existing firewall rules are not changed.
- Packets pass the host firewall first, so the `INPUT` rules of a server must allow the TCP port.
- Only an `RST` with exactly the expected sequence number closes a connection. One that is merely inside the window receives a challenge ACK. All others are ignored.

With `interface-name`, both directions are bound to that interface.

The three modes use the same wire format, and the two ends need not use the same one. `raw` is tested in both directions with `tun` and `driver`.

**Unprivileged fallback** is configured on each side:

- With `transport.config.allow-udp-fallback: true`, an `adtp-ftcp` server in `driver` mode also accepts and answers raw `adtp-udp` packets on the same port. Default value is `false`.
- Unprivileged clients choose `error`, `fallback-udp`, `fallback-tcp`, or `disable` in [`config.on-unprivileged`](/docs/config/config/#config-on-unprivileged). A port formula is optional.

### The disguise of `adtp-udp-quic`

This carrier puts ADTP packets into UDP datagrams that look like Chrome visiting a website over QUIC v1. ADTP and the proxy protocol inside are unchanged. A connection can open in two ways:

- **Full handshake** (default): every connection looks like the first visit to the website.
- **Resumed session**: used when [`send-earlydata`](#client-configuration) is `true`. The first connection to a server is still a full handshake. Connections in the next 12 hours resume the session with 0-RTT data, as a browser does.

| Order | Direction | Full handshake | Resumed session |
| :---: | --- | --- | --- |
| 1 | Client → server | Initial: ClientHello, with the ADTP `CLIENT_HELLO` hidden in it | Initial: ClientHello. 0-RTT: ADTP `CLIENT_HELLO` and early data |
| 2 | Server → client | Initial: ServerHello. Handshake: as much data as a certificate takes. 1-RTT: ADTP `SERVER_HELLO` | Initial: ServerHello. Handshake. 1-RTT: ADTP `SERVER_HELLO` |
| 3 | Client → server | Initial: ACK. Separate Handshake datagrams: ACK, Finished | The same |
| Then | Both | 1-RTT: ADTP packets | The same |

| Cost | Full handshake | Resumed session |
| --- | :---: | :---: |
| Opening an ADTP connection | 1 RTT | 1 RTT |
| First visit, until the first answer of the target | 2 RTT | 1 RTT ([early data](#data-in-the-first-flight-0-rtt)) |
| Opening of each path | about 8.5 KB | about 5.6 KB |

The number of round trips is the same as with `adtp-udp`. The ClientHello of a full handshake takes two datagrams, and the server can answer only when both have arrived. If one is lost, the client sends them again after about 200 milliseconds. After 2 seconds without an answer, the client switches source ports on its next send. If binding fails, it keeps the original socket and retries on the following send.

- Initial packets are encrypted as in RFC 9001, so anyone can open and check them. The content of the ClientHello (including the `0xca34` trust anchors extension and, on resumed sessions, the `0x3127` initial RTT transport parameter), the 1250-byte datagrams and the split and shuffled CRYPTO frames are those of Chrome. The code is shared with the Hysteria 2 client. With `fingerprint: cronet`, libcronet writes the opening instead.
- A full handshake encrypts the `CLIENT_HELLO` and hides it in the `X25519MLKEM768` key. That key is random anyway. Its length and distribution stay the same.
- The Handshake packets are random bytes. Real ones look the same to an observer. The client's Handshake ACK and Finished leave in separate datagrams sized from the connection ID length and the chosen cipher suite.
- A data packet gets a short header only: 5–21 bytes up (1 byte plus the 4–20 byte server connection ID) and 1 byte down. Outer UDP payloads stay within 1250 bytes up and within the measured website's datagram size down (1250 bytes without `target`), while preserving smaller user-configured `mtu` values. Updated measurements apply to the next batch of data. If FEC overhead would push a datagram over the limit, the sender skips FEC for that datagram. The plaintext header of ADTP is covered with an AES mask, as in QUIC header protection. ADTP encrypts the payload, and it is not encrypted again. This is why `cipher` must not be `none`.
- `sockets`, port hopping and address changes all work. Every new socket goes through its own opening. After an address change or a server restart, the server uses the connection ID for routing and confirms the address after authenticating fresh ADTP data. The sealed handshake reply is bound to the original Initial connection ID.

#### Active probing

The client makes the connection ID in its first datagram from the PSK. To others it looks random. The server uses it to recognize its own clients at once. Everyone else is a stranger, including clients with a wrong PSK and replayed openings.

- With [`target`](#server-configuration), the datagrams of strangers go to that website unchanged, and its answers come back unchanged. A prober completes a handshake with the real website and sees its certificate.
- With [`http-target`](#server-configuration), the server answers strangers over HTTP/3 with its own certificate and reverse-proxies their requests to an ordinary HTTP site (mutually exclusive with `target`).
- When neither is set, strangers get no answer.

With `target` or `http-target`, the server also starts a handshake once an hour with the `sni` of its clients. It notes the form of the ServerHello, the server connection ID length (clamped to 4–20 bytes; 8 bytes when neither is set) and the number and sizes of the datagrams, and copies them in its own handshakes. Without `target` or `http-target` it uses a fixed, common shape.

Relaying has limits. There are at most 512 strangers at a time, and at most 256 new ones per second. A stranger is dropped after 60 idle seconds, or after 10 while the address is not verified. An unverified address gets at most 3 times the bytes that it sent. `target` must not be the listener itself. The sockets towards the website use the `routing-mark` and `interface-name` of the inbound. If the website runs on the same machine, `interface-name` does not apply, because that interface does not lead there. The server's own clients never go through the website.

Replay protection has these requirements:

- The clocks of client and server must not differ by more than 5 minutes. Otherwise the client counts as a stranger, and the server logs a warning.
- After a restart, the server refuses openings that were made before it. A client whose clock is slow has to wait that much longer until it can connect. If its clock is fast, its openings from just before the restart still pass. With a clock that is 20 seconds fast, an opening recorded in the last 20 seconds before the restart can be replayed once more. Whoever replays it gets an answer in the right form, but no certificate and no usable connection. Keep the clocks of clients right.
- If several servers share a PSK, an opening recorded at one can be replayed once at another. Use a different PSK for every server.

#### What still differs

- If the website in `sni` is not hosted on the IP address of the server, a DNS lookup shows it. `target` should be the same website as `sni`.
- If the target website uses a connection ID shorter than 4 bytes, the server still uses 4 bytes.
- The server does not answer replayed datagrams from after the handshake. A real website may answer them with a stateless reset.
- Someone who keeps an opening from reaching the server can be the first to use it, from another address. They get an answer in the right form, but no certificate and no connection.
- The website is measured once an hour, so the size of the handshake stays the same for that time. With a real website, an ECDSA signature varies by 1 or 2 bytes. If a certificate chain makes the answer larger than about 7 KB, the rest is not sent.
- Initial packet numbers always use a 1-byte encoding with an empty token; on resumed sessions 0-RTT datagrams leave right behind the Initials without a few-millisecond browser scheduling gap; the `0xca34` (`trust_anchors`) body is a fixed snapshot that has to be updated as Chrome evolves.
- Retransmission timing, acknowledgement and keepalive sizes (carrying ADTP's inner header), the absence of an automatic HTTP/3 `SETTINGS` short packet right after `Finished`, and idle/keepalive intervals (following ADTP's `keepalive-interval-sec` and `idle-timeout-sec` instead of closing silently after 30 idle seconds) still differ from a browser.
- A network that throttles or blocks QUIC does the same to this carrier.

### The disguise of `adtp-ftcp-tls`

`adtp-ftcp-tls` makes a Fake-TCP connection look like a normal Chrome TLS 1.3 connection to first-packet inspection and active probing. Servers support only `ftcp-mode: raw` on Linux (`auto` selects `raw`, and any other mode fails at startup); clients support `raw`, `driver` and `tun` on Linux and `driver` on Windows. `cipher` must not be `none`, clients require [`sni`](#client-configuration) and `psk`, servers require `psks` and either [`target` or `http-target`](#server-configuration), and `allow-udp-fallback` is not allowed.

#### Handshake, probing and kernel takeover

1. **Chrome TLS 1.3 handshake**: after the TCP 3-way handshake, the client builds a TLS 1.3 `ClientHello` record using the same Chrome fingerprint generator as DirTLS. The ADTP `CLIENT_HELLO` is encrypted with ChaCha20-Poly1305 under a PSK-derived key and placed inside the GREASE ECH (`0xfe0d`) extension payload, using total record lengths and ECH payload lengths (`144 / 176 / 208 / 240` bytes) that genuine Chrome emits; the outer `ClientHello` header and key-share extensions are bound as AEAD associated data. At the same time, `X25519MLKEM768` (`0x11ec`) in `key_share` performs a real hybrid post-quantum key exchange whose 64-byte shared secret is mixed into the ADTP session keys. Handshake bytes are split once according to the peer's advertised MSS, and any retransmission after segment loss or reordering reuses the original TCP sequence numbers and exact bytes.
2. **Zero-byte-loss relaying for strangers**: the server's kernel TCP listener completes the 3-way handshake and inspects the first record with `MSG_PEEK` without consuming bytes from the receive queue. Any connection that is not TLS, does not complete the first record in time, fails AEAD verification, falls outside `replay-window-ms`, or hits the replay cache is handed intact from byte 0 to the server's configured `target` (relayed verbatim to that TLS 1.3 website) or `http-target` (terminated with the server's own certificate and reverse-proxied to an ordinary HTTP site; non-TLS input is handled as plain HTTP), never chosen from the client's `sni`, and checked against self-loops back to the listener. Relaying is bounded to 512 concurrent connections, a 60-second idle timeout and a 300-second maximum lifetime; when full, new stranger connections close immediately without hanging or triggering expensive cryptography.
3. **Target record-size probing and caching**: the server periodically performs a real Chrome TLS 1.3 handshake using the client's `sni` against `target` or `http-target`, measures the count and lengths of the `0x17` handshake records sent after `ServerHello` while waiting for `ClientFinished`, and caches the result for 15 minutes (with a 30-second backoff after a probe failure). Before the first probe succeeds or when probing fails, the server does not block handshakes and falls back to emitting a single `2048`-byte encrypted handshake record.
4. **Kernel-to-userspace `raw` takeover**: once authenticated, the server consumes the `ClientHello` and writes `ServerHello`, `ChangeCipherSpec`, and the `0x17` encrypted handshake records (carrying the ADTP `SERVER_HELLO`) sized to the measured `target` profile. Early data that has arrived goes to ADTP at once, and about the first 10 KB of answers also leave through the kernel, without waiting for the takeover. After the kernel send queue is fully acknowledged (`TIOCOUTQ == 0`), the server attaches `SO_ATTACH_FILTER` to freeze further kernel ingress processing, drains any bytes already queued behind the `ClientHello`, enables `TCP_REPAIR` to read exact `snd_nxt`/`rcv_nxt`, and retains the repair-mode file descriptor for the lifetime of the flow so the kernel emits no `RST` or retransmissions. The client answers with `ChangeCipherSpec` and `Finished`.

#### Data plane, closing and unprivileged fallback

- **Single-layer record framing**: steady-state packets satisfy `1 ADTP packet == 1 TLS 1.3 0x17 record <= 1 TCP segment`. A 5-byte record header `0x17 0x03 0x03 || u16 len` replaces `adtp-ftcp`'s 2-byte length prefix; the extra 3 bytes are deducted from MTU so a record never spans two TCP segments. Payloads are encrypted once by ADTP, and the first 6 plaintext bytes of the ADTP base header are masked with an `AES-128-ECB` digest of the trailing 16-byte authentication tag. First-flight data (0-RTT) is off by default; setting `send-earlydata: true` preserves the standard `EarlyGate` and anti-replay rules.
- **Close appearance**: on close, the sender emits a 24-byte encrypted `close_notify` alert record (5-byte header plus 19-byte ciphertext) followed by `FIN|ACK`.
- **Unprivileged fallback to UDP**: when required privileges are missing and [`config.on-unprivileged.adtp-ftcp`](/docs/config/config/#config-on-unprivileged) is set to `fallback-udp` (or `fallback-tcp`), an `adtp-ftcp-tls` node is rewritten to `adtp-udp` (or `tcp`), `sni`, `target`, `http-target` and Fake-TCP options are stripped automatically so startup succeeds, a warning is logged, and the **TLS 1.3 wire disguise is lost** (servers also lose `target` / `http-target` cover responses).

#### Limits and when to use DirTLS instead

To avoid head-of-line blocking, Fake-TCP does not retransmit lost steady-state TCP sequence numbers at the outer TCP layer; loss is recovered inside ADTP by FEC or stream ARQ, leaving **unfilled TCP sequence-number holes** on the wire. First-packet inspection, stateless packet filters, and active probers see a normal Chrome TLS 1.3 session, **but stateful middleboxes that reassemble the entire TCP byte stream or audit sequence-hole and SACK consistency across a connection can detect it**. On paths with such middleboxes, use [DirTLS](/docs/protocols/dirtls/) instead, or set `fill-holes` on the client.

With `fill-holes: true`, acknowledgments wait at a hole and carry SACK, and the sender repeats the segment after about one round trip, with the same sequence number and bytes. Both ends agree on this inside the encrypted part of the handshake, so it cannot be seen from outside. What still differs: holes that are open when the connection closes stay open, the window is constant with `driver`, and every TCP segment begins with a new TLS record.

### Windows Driver

Windows does not let programs send TCP packets of their own. Only `ftcp-mode: driver` is supported there, and it needs administrator rights. calibox looks for a driver in the directory of `calibox-core.exe` and nowhere else:

| Order | Files | How it works | Signature |
| --- | --- | --- | --- |
| 1 | `WinDivert.dll` and `WinDivert64.sys` | calibox handles the TCP packets itself, and takes those of the peer before Windows sees them | Signed. Part of the Windows packages, or take them from the `x64` directory of [WinDivert](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) 2.2.2-A |
| 2 | `ftcp-win.sys` | calibox uses UDP, and the driver turns it into TCP packets, like `driver` on Linux | Not signed by Microsoft, so it only loads in [test mode](https://learn.microsoft.com/windows-hardware/drivers/install/the-testsigning-boot-configuration-option). Built from [`tools/kernel/windows`](https://github.com/jadrens/calibox-core/tree/main/tools/kernel/windows) |

`ftcp-win.sys` is only tried if WinDivert is missing or does not work.

- calibox checks the SHA-256 of the files first. It only loads the versions that it was compiled for, and nobody can replace a file between the check and the loading. WinDivert has to be the original 2.2.2-A. After building `ftcp-win.sys` yourself, update its hash and rebuild calibox, see `tools/kernel/windows/README.md`.
- Only administrators should be able to write to the directory of `calibox-core.exe`. Otherwise other programs could replace `calibox-core.exe` itself.
- The driver loads by itself on first use and needs no installation. It stays in memory after calibox exits, but no longer handles packets. To delete or update the files, run `sc stop WinDivert` or `sc stop CaliboxFtcp` first.
- A server with `ftcp-win.sys` needs the UDP port of the same number open in the Windows firewall. WinDivert works in front of the firewall and needs no rule.
- Antivirus software and the anti-cheat programs of games may block WinDivert.

### Startup Presets, Warm Start & Per-Sender Overrides

The startup policy applies only to the local sender and is not negotiated on the wire. The client controls upload and the server controls download.

- In retransmit mode, `startup` sets the initial `cwnd`, the initial `pacing`, the ACK growth rate, and the send warm-start cap. In FEC mode it only sets how much is sent at once at the start; see [Configuration](#configuration). Available values: `conservative`, `normal` (default), `aggressive`, `insane`.
- FEC mode remembers the bandwidth to a server. A new connection starts from half of it once the round-trip time fits.
- In retransmit mode, `congestion.warm-start: true` starts from the local send history. `congestion.rx-warm-start: true` uses the reverse receive history as a hint. Both are enabled by default.
- `congestion.ml-startup` defaults to `false`. When enabled, `ml-startup` requires `auto`/`bbr3`.
- `startup-overrides` accepts 14 keys: 2 common and 12 retransmit-only. Omitted keys keep the value of the selected `startup` preset. Overrides require `auto`/`bbr3` and `ml-startup: false`.
- `max-rate-bps` limits the sending rate in both modes. All connections of the node share it. There is no limit by default.

When packets are lost during startup in retransmit mode, the sender checks for a queue and whether delivery still grows with the sending rate. If there is no queue and delivery keeps growing, the loss belongs to the path, so the sender keeps accelerating and repairs the loss. Otherwise it slows down.

After startup, `bbr3` slows down slightly at regular intervals. Loss that remains during that time belongs to the path. The sender raises its rate to make up for it instead of slowing down every round.

See [Configuration](#configuration) for all keys and bounds.

The redundancy of datagrams follows from `dial`, the loss rate and the time between packets. Several datagrams share a repair. The more get lost, the fewer share one and the sooner it comes. With `dial: 0`, about 1% of them still cannot be restored. Each step of 25 below that divides this share by ten, and each step above multiplies it by ten, up to 50%. The repairs at the end of stream data follow the same share. While nothing is lost, there is still about one repair per quarter of a round trip, so that the first loss need not be sent again. There are at most 2 repairs per packet. When packets get lost while there is a queue, the sender briefly sends hardly any repairs. If fewer packets get lost then, the repairs had filled the link, and from then on they only grow as far as no queue forms. If as many get lost as before, the path itself loses them, and the redundancy returns to what it was. When burst or tail loss exceeds the repairs, the receiver reports what is missing with `FEC_FEEDBACK` (`0x0E`) and the sender adds it.

### Optional Multi-Socket & Port Hopping

Clients can opt into `sockets` (`1–8`, default `1`) and `hop-interval-sec` (`0` off, or `5–3600` seconds; optionally paired with `hop-ports`), while servers bound accepted validated paths with `max-paths` (`1–8`, default `8`). `adtp-udp`, `adtp-udp-obfs`, `adtp-udp-quic` and `adtp-ftcp` are supported:

- **Zero overhead by default**: with `sockets: 1` and `hop-interval-sec: 0`, no extra capability byte is sent and no background task is spawned.
- **Make-before-break validation**: new or hopped sockets bind in the background, complete any Fake-TCP 3-way handshake and encrypted `PathChallenge`/`PathResponse` exchange (with a 3× server anti-amplification budget before validation), and only then carry data. A replaced 5-tuple is still accepted for 6 seconds, so packets in flight are not lost.
- **Independent paths**: every path has its own packet numbers, ACKs, RTT, loss detection, congestion control, pacer, FEC and MTU. Streams are shared by all paths. When the 5-tuples take different routes, throughput comes close to the sum of the routes. The path number is in the top 3 bits of the packet number and adds no bytes.
- **Fast paths first**: a slower path helps only when more data is waiting than the faster ones can send in time. Interactive traffic stays on the fastest path.
- **One path per bottleneck**: when several paths go through the same bottleneck queue, only one carries data. The others stand by and are tested again from time to time, so the connection takes about as much as a single flow. This takes a few seconds of steady traffic to find out. Until then it takes more.
- **Failover**: a path that does not answer for a whole PTO gets no more data and is pinged. If that stays without an answer too, its unacknowledged data moves to the other paths, and the client gives it a new 5-tuple.

Several sockets are no faster when all 5-tuples take the same route. They are worth it when routes have separate limits, or when each 5-tuple is limited on its own. If the shared bottleneck has only a small buffer, four sockets in FEC mode can take more than a single flow, resend more, and stall for seconds in rare cases. Start with two.

## Configuration

ADTP is not an inbound or outbound type. It is a `transport` for `ss`, `ss2022` and `vless`, configured in `transport.config`.

### Server configuration

```yaml typical adtp-udp
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-server-typical -->
```

```yaml full adtp-udp
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-server -->
```

```yaml typical adtp-udp-obfs
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-server-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-server -->
```

```yaml typical adtp-udp-quic
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-server-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-server -->
```

```yaml typical adtp-ftcp
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-ftcp-server-typical -->
```

```yaml full adtp-ftcp
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-ftcp-server -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: adtp/yaml-example-server -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-server -->
```

**`transport.type`**: `string`

<!-- quote: adtp/types -->

<!-- quote: adtp/fields-common -->

<!-- quote: adtp/fields-server -->

<!-- quote: adtp/fields-obfs -->

<!-- quote: adtp/fields-target -->

<!-- quote: adtp/fields-ftcp -->

<!-- quote: adtp/fields-driver -->

<!-- quote: adtp/fields-udp-fallback -->

<!-- quote: adtp/fields-tun -->

### Client configuration

```yaml typical adtp-udp
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-client-typical -->
```

```yaml full adtp-udp
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-client -->
```

```yaml typical adtp-udp-obfs
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-client-typical -->
```

```yaml full adtp-udp-obfs
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-obfs-client -->
```

```yaml typical adtp-udp-quic
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-client-typical -->
```

```yaml full adtp-udp-quic
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-udp-quic-client -->
```

```yaml typical adtp-ftcp
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-ftcp-client-typical -->
```

```yaml full adtp-ftcp
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-ftcp-client -->
```

```yaml typical adtp-ftcp-tls
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-client-typical -->
```

```yaml full adtp-ftcp-tls
<!-- quote: adtp/yaml-example-client -->
    transport:
      <!-- quote: adtp/yaml-ftcp-tls-client -->
```

ADTP outbounds support neither `dialer-proxy` nor `allowed-dialer-group`.

<!-- quote: adtp/fields-common -->

<!-- quote: adtp/fields-client -->

<!-- quote: adtp/fields-obfs -->

<!-- quote: adtp/fields-sni -->

<!-- quote: adtp/fields-ftcp -->

<!-- quote: adtp/fields-driver -->

<!-- quote: adtp/fields-tun -->

<!-- quote: adtp/unprivileged -->
