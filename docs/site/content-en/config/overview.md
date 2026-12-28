---
title: Overview
sidebar_position: 1
---

# Overview

```yaml
version: 1
config: {}
perf: {}
stats: {}
api: {}
users: []
inbounds: []
outbounds: []
groups: []
route: []
qos: {}
dns: {}
sniffer: {}
mitm: {}
capture: {}
proxy: {}
```

The configuration file must have the extension `.yaml` or `.yml`. Relative paths are resolved from the directory of the configuration file. A misspelled or unknown field is an error, not a warning.

**`version`**: `integer`

The version of the configuration format, currently `1`. It must be the first line of the file, with no comment before it.

Without this line, the file counts as version `1`. Empty lines before it are ignored. An older version is converted one version at a time when the core reads it. The core runs with the result and does not change the file. To update the file itself, run `calibox-core convert -o new.yaml config.yaml`, which keeps the comments. A version newer than the core supports is an error.

**`config`**: [`object`](/docs/config/config/)

Data directory, logging, process lookup, persistence and updates.

**`perf`**: [`object`](/docs/config/perf/)

Performance profile, IP and domain matchers, cache sizes, allocator settings and SIMD selection. The default is `profile: client`.

**`stats`**: [`object`](/docs/config/stats/)

Switches for traffic accounting and its persistence in `stat.db`. By default they follow `api.enable`.

**`api`**: [`object`](/docs/config/api/)

The REST and WebSocket controller, and the static files served at `/ui`. The default is `enable: false`. See [WebAPI](/docs/other/webapi/).

**`users`**: [`list of objects`](/docs/config/users/)

Global users and their shared `traffic-limit` quotas. The default is an empty array.

**`inbounds`**: [`list of objects`](/docs/config/inbounds/)

Inbound listeners. Required. Must contain at least 1 item.

**`outbounds`**: [`list of objects`](/docs/config/outbounds/)

Outbound nodes. `DIRECT` and `REJECT` are built in and can be overridden by name.

**`groups`**: [`list of objects`](/docs/config/group/)

`select`, `url-test`, `fallback`, `load-balance`, and `dialer` groups. The default is an empty array.

**`route`**: `list of strings`

Routing rules, `SLOT` anchors and `LUA` scripts, in order. Required. Must contain at least 1 item. See [route](/docs/config/route/).

**`qos`**: [`object`](/docs/config/qos/)

Weighted bandwidth sharing and rate limits per route rule. Default `enable: false`.

**`dns`**: [`object`](/docs/config/dns/)

The dual-stack Fake-IP DNS server, its upstreams, static `hosts` and port 53 hijacking. The default is `enable: true` on `127.0.0.1:1053`.

**`sniffer`**: [`object`](/docs/config/sniffer/)

Reads the domain from the HTTP `Host` header, the TLS SNI or the QUIC Initial SNI. The default is `enable: false`.

**`mitm`**: [`object`](/docs/config/mitm/)

Local HTTPS decryption, the root CA and rewrite rules. The default is `enable: false`.

**`capture`**: [`object`](/docs/config/capture/)

Records HTTP traffic, and HTTPS traffic decrypted by MITM, in a ring buffer. The default is `enable: false`.

**`proxy`**: [`object`](/docs/config/tun/)

TUN capture (`tun`) and the GNOME system proxy (`system-proxy`). Disabled by default.

## CLI

```sh
calibox-core -c config.yaml                  # Run
calibox-core --check -c config.yaml          # Validate only (alias -t)
calibox-core -d /etc/calibox -c config.yaml  # Set working directory
```

See [Command Line](/docs/other/cli/) for all options.

## Complete Reference YAML

The example mirrors `examples/linux.yaml`. It includes all 15 top-level blocks and their optional variants.

```yaml
# Calibox Linux config example (validate: cargo run --locked -- --check -c examples/linux.yaml)

# stats:                                        # [optional] Traffic statistics toggles and persistence (disabled items add zero hot-path overhead)
#   persist: false                              # Persist cumulative traffic to <data-dir>/stat.db (default false)
#   history: false                              # Record when traffic happened (default false)
#   record-interval: 15s                        # How often totals and history are written (1s..=5m)
#   retention: {5m: 2d, 1h: 90d, 1d: forever}   # How long each resolution of the history is kept
#   users: true                                 # Per-user traffic stats (default follows api.enable && authenticated users exist; traffic-limit quotas always apply)
#   connections: true                           # Per-active-connection, inbound, outbound and domain traffic stats (default follows api.enable)
#   apps: true                                  # Per-app/UID/process traffic stats, looks up the process of every connection (default true if api.enable and find-process: always)

# perf:                                         # [optional] Performance profile, matchers, caches, allocator and SIMD acceleration (fields set to `profile`, the default, follow the profile)
#   profile: client                             # Performance preset: low-mem | low-compute | client-lite | client (default) | client-heavy | server-lite | server | server-heavy | max-throughput | dynamic
#   route:                                      # When to look up or load what the rules need: on-demand (default, when a connection reaches a rule that needs it) | always | off
#     find-socket: on-demand                    # UID and mark of the socket, also needed by find-process
#     find-process: on-demand                   # Process name, path and GID (names of other users' processes need root or CAP_SYS_PTRACE)
#     find-protocol: on-demand                  # Protocol from the first data of the client, for PROTOCOL and LUA rules (needs sniffer.enable)
#     find-server-first-protocol: on-demand     # The same on ports where the server speaks first, such as SMTP and MySQL (waits about 10 ms)
#     load-asndata: on-demand                   # ASN database (off: rules with IP-ASN are ignored)
#     load-geoip: on-demand                     # GeoIP data (off: rules with DST-GEOIP and SRC-GEOIP are ignored)
#     load-geosite: on-demand                   # GeoSite data (off: rules with GEOSITE are ignored)
#     geoip-load-mode: profile                  # Memory use of GeoIP data: standard | low-mem
#     geosite-load-mode: profile                # Memory use of GeoSite data: standard | low-mem
#   linux:                                      # Only has an effect on Linux and Android, ignored elsewhere
#     tcp-splice: profile                       # The kernel forwards plain TCP with splice(2) (false copies in userspace)
#     splice-pipe-kb: profile                   # Splice pipe size (KiB, 16..=1024)
#     huge-pages: profile                       # Enable MADV_HUGEPAGE hints for large lookup tables
#     allocator-arenas: profile                 # Allocator arena count (0..=128, 0 uses the allocator default; glibc only)
#     allocator-trim: profile                   # Return unused memory regularly (glibc only)
#   win:                                        # Only has an effect on Windows, ignored elsewhere
#     precise-timer: profile                    # Timers of 1 ms while ADTP and HY2 pace what they send
#     udp-segmentation: profile                 # adtp-udp sends many packets with one call (USO)
#     udp-coalescing: profile                   # adtp-udp receives many packets with one call (URO)
#   ip-matcher: profile                         # IP rule matcher: binary-search | dir24-8
#   domain-matcher: profile                     # Domain rule matcher: compact | fast
#   checksum: profile                           # Checksum implementation: auto (detect CPU) | scalar | simd
#   salamander-xor: profile                     # HY2 Salamander obfuscation implementation: auto (detect CPU) | scalar | simd
#   gf256-fec: profile                          # ADTP GF(256) FEC codec implementation: auto (detect CPU) | scalar | simd
#   relay-buffer-kb: profile                    # Relay buffer size (KiB, 4..=1024)
#   tun-tcp-buffer-kb: profile                  # smoltcp per-TCP-connection buffer size (KiB, 8..=256)
#   dir24-8-min-ranges: profile                 # Minimum IPv4 CIDR ranges to build a dir24-8 table (1..=65536)
#   route-cache-size: profile                   # Route decision cache cap (0..=65536, 0 disables)
#   route-cache-ttl-secs: profile               # Route decision cache entry TTL in seconds (5..=3600)
#   dns-answer-cache-size: profile              # Upstream DNS answer cache cap (0..=65536, 0 disables)
#   dns-message-cache-size: profile             # Full DNS response message cache cap (0..=65536, 0 disables)
#   stats-batch-kb: profile                     # Per-connection local stats flush byte threshold (KiB, 4..=1024)
#   stats-batch-ops: profile                    # Per-connection local stats flush operation count threshold (1..=512)
#   stats-max-buckets: profile                  # Max traffic stats dimension buckets (64..=65536)
#   sqlite-cache-kb: profile                    # Runtime SQLite page cache cap (KiB, 64..=16384)
#   dynamic-scaling: profile                    # Enable dynamic cache scaling for route and DNS caches
#   dynamic-shrink-idle-secs: profile           # Idle threshold in seconds before dynamic shrink (15..=3600)
#   dynamic-tick-secs: profile                  # Dynamic shrink check interval in seconds (5..=600)
#   worker-threads: profile                     # Tokio worker thread count (0..=256, 0 = auto by CPU cores; startup only)
#   max-blocking-threads: profile               # Tokio blocking pool thread cap (1..=512; startup only)
#   thread-stack-kb: profile                    # Tokio worker thread stack size (KiB, 256..=16384; startup only)
#   tokio-event-interval: profile               # Tokio I/O & timer driver poll interval ticks (1..=1024; startup only)
#   tokio-global-queue-interval: profile        # Tokio global queue poll interval ticks (1..=1024; startup only)
#   tcp-nodelay: profile                        # Set TCP_NODELAY on TCP sockets
#   tcp-listen-backlog: profile                 # TCP listener listen(2) backlog (16..=65535)
#   tcp-keepalive-secs: profile                 # TCP keepalive idle probe interval (seconds, 0..=7200, 0 disables)
#   tcp-recv-buffer-kb: profile                 # TCP SO_RCVBUF override (KiB, 0 or 4..=16384, 0 = kernel autotune)
#   tcp-send-buffer-kb: profile                 # TCP SO_SNDBUF override (KiB, 0 or 4..=16384, 0 = kernel autotune)
#   udp-recv-buffer-kb: profile                 # UDP SO_RCVBUF override (KiB, 0 or 16..=32768, 0 = kernel default)
#   udp-send-buffer-kb: profile                 # UDP SO_SNDBUF override (KiB, 0 or 16..=32768, 0 = kernel default)
#   udp-session-idle-secs: profile              # UDP session idle timeout (seconds, 5..=3600)
#   udp-channel-capacity: profile               # Per-UDP-session packet channel capacity (8..=4096)
#   fullcone-max-bindings: profile              # FullCone NAT cached port binding cap (0..=65536, 0 disables caching)
#   dns-max-concurrent: profile                 # Max concurrent DNS queries (16..=65536)
#   probe-concurrency: profile                  # Max concurrent outbound health/latency probes (1..=256)
#   tun-icmp-concurrency: profile               # Max concurrent TUN ICMP echo tasks (4..=4096)
#   adtp-conn-window-kb: profile                # Default ADTP connection-level receive window (KiB, 64..=65536; overridable per node)
#   adtp-stream-window-kb: profile              # Default ADTP per-stream receive window (KiB, 16..=65536, <= conn-window)
#   adtp-fec-max-window: profile                # Default ADTP FEC data shard window cap (1..=64)
#   adtp-replay-window: profile                 # Default ADTP anti-replay sliding window (packets, 64..=65536)
#   adtp-slab-pool-kb: profile                  # Default ADTP slab buffer pool budget (KiB, 0..=65536, 0 disables)

config:                                         # Global core runtime parameters
  data-dir: .                                   # Directory for Geo data, RULE-SET, Lua scripts and runtime databases; resolved relative to this file (default .)
  mode: rule                                    # Routing mode: rule (default, follow route rules) | global (use GLOBAL select group) | direct (all direct)
  mode-switch-behavior: reset-conn              # Existing connections when mode changes: reset-conn (default, disconnect) | keep-conn (keep on old outbound)
  log-level: info                               # Log level: debug | info (default) | warning | error | silent (used when RUST_LOG is unset)
  persist:                                      # What to save to databases in data-dir
    test-history: false                         # Node and group latency test history, to history.db (max 10 entries per target, default false)
    runtime-config: false                       # Runtime parameters changed via PATCH /configs, to config.db (default false)
    route: true                                 # Route rules added through the API, to route.db (default true)
  test-semirtt: false                           # Exclude connect and handshake time from latency tests, measure a single HTTP round-trip RTT only (default false)
  # on-unprivileged: error                      # [optional] Fallback policy when unprivileged: error (default) | degrade | object block
  # on-unprivileged:
  #   default: error                            # Default action for unspecified items (error | degrade)
  #   privileged-port: "x + 10000"              # Ports < 1024: error | skip | formula (supports x/port, arithmetic, ternary) | { overrides, formula, on-conflict }
  #   adtp-ftcp: { action: fallback-udp, port: "x + 1000" } # error | fallback-udp | fallback-tcp | disable (optional port formula)
  #   tun: disable                              # error | strip-route | disable
  #   tproxy: skip                              # error | skip
  #   socket-bind: ignore                       # error | ignore
  #   icmp: local                               # error | local | blackhole
  #   tcp-cc: kernel-default                    # error | kernel-default
  # updates:                                    # [optional] Online update sources, updated in the background every interval
  #   core:                                     # [optional] Core binary update source [replacing a binary in system dirs such as /usr/local/bin needs write permission or root]
  #     url: 'https://updates.example.org/calibox-core' # Core binary download URL (HTTPS only)
  #     interval: 7d                            # [optional] Update interval of this source (seconds or a duration with s/m/h/d/w such as 30m or 1d12h; 1s..=365d, 0 = never, default 24h)
  #   geoip:                                    # [optional] GeoIP database update source (written to data-dir; rules reload after an update)
  #     url: 'https://updates.example.org/GeoIP.dat' # GeoIP.dat download URL
  #     interval: 24h                           # [optional] Update interval of this source (seconds or a duration with s/m/h/d/w such as 30m or 1d12h; 1s..=365d, 0 = never, default 24h)
  #   geosite:                                  # [optional] GeoSite database update source
  #     url: 'https://updates.example.org/GeoSite.dat' # GeoSite.dat download URL
  #     interval: 12h                           # [optional] Update interval of this source (seconds or a duration with s/m/h/d/w such as 30m or 1d12h; 1s..=365d, 0 = never, default 24h)
  #   asn:                                      # [optional] ASN database update source (for IP-ASN rules; an uncompressed .mmdb, written to data-dir/ASN.mmdb)
  #     url: 'https://updates.example.org/ASN.mmdb' # ASN.mmdb download URL
  #     interval: 7d                            # [optional] Update interval of this source (seconds or a duration with s/m/h/d/w such as 30m or 1d12h; 1s..=365d, 0 = never, default 24h)
  #   ui:                                       # [optional] Web dashboard static bundle update source (unpacked over api.ui or <data-dir>/ui)
  #     url: 'https://updates.example.org/ui.zip' # Dashboard ZIP archive download URL
  #     interval: 30d                           # [optional] Update interval of this source (seconds or a duration with s/m/h/d/w such as 30m or 1d12h; 1s..=365d, 0 = never, default 24h)

api:                                            # REST/WebSocket control API and static dashboard server
  enable: true                                  # Enable the HTTP/WS control API (default false)
  listen: '127.0.0.1:19090'                     # Control API listen address (default 127.0.0.1:19090; a non-empty secret is required on non-loopback addresses) [port < 1024 needs root / CAP_NET_BIND_SERVICE]
  secret: 'passstr'                             # Bearer auth secret (required on non-loopback addresses)
  ui: ./ui-web                                  # Static dashboard directory, served at GET /ui/ (resolved relative to the config file, optional)
  redact-logs: true                             # Redact passwords, private keys and other credentials in log streams and output (default true)

# users:                                        # [optional] Global user directory (reused for inbound auth, traffic quotas and outbound credentials)
#   - name: alice                               # Unique user name (exposed in /users; referenced by IN-USER rules and user)
#     id: 7                                     # Optional unique user ID (non-negative integer or string; referenced by IN-USER-ID rules and user: { id: 7 })
#     traffic-limit: 10GiB                      # Optional hard quota on combined up+down traffic (positive integer bytes or string with B/KB..PB/KiB..PiB unit; omit for unlimited)
#     username: 'alice-basic'                   # Optional HTTP(S)/SOCKS5/Mixed username (defaults to name when omitted)
#     short-password: 'shortpasswd'             # Optional short password preferred by HTTP(S)/SOCKS5/Mixed (falls back to password when omitted)
#     password: 'passwd'                        # Optional generic password (for HY2, TUIC, AnyTLS, SS, SS2022, or Basic/SOCKS5 fallback; use a Base64 key for SS2022)
#     uuid: '<user UUID>'                       # Optional user UUID (for VLESS, TUIC and LFP)
#     short-id: '<REALITY short-id>'            # Optional REALITY-specific short-id (even-length hex, 0..=16 chars; requires uuid)

inbounds:                                       # Inbound listener list (at least one required)
  - name: local-http                            # Unique inbound name (referenced by IN-NAME, proxy.tun.inbound, proxy.system-proxy.inbound)
    type: http                                  # Inbound type: http (HTTP/1.1 and CONNECT proxy)
    listen: '127.0.0.1:17890'                   # Listen IP and port; several ports are possible, e.g. 127.0.0.1:1080/2000-2010, or a list [port < 1024 needs root / CAP_NET_BIND_SERVICE]
    # interface-name: eth0                      # [optional] Bind the listen socket to a NIC (SO_BINDTODEVICE; the same port can be reused across NICs) [requires root / CAP_NET_RAW]
    # users:                                    # [optional] Inbound client auth list (omit for no auth)
    #   - username: '<user>'                    # Inline auth username
    #     password: '<pass>'                    # Inline auth password
    #   # - user: alice                         # [variant] Reference a global users name (or write user: { id: 7 })

  - name: local-socks                           # Unique inbound name
    type: socks5                                # Inbound type: socks5 (TCP CONNECT and UDP ASSOCIATE)
    listen: '127.0.0.1:17891'                   # Listen IP and port (derived UDP sockets reuse the same IP) [port < 1024 needs root / CAP_NET_BIND_SERVICE]
    # interface-name: eth0                      # [optional] Bind listen and derived UDP sockets to a NIC [requires root / CAP_NET_RAW]
    # fullcone: false                           # [optional] Enable Fullcone endpoint-independent NAT for direct UDP sessions (default false)
    # users:                                    # [optional] SOCKS5 auth user list (inline username/password or user reference)
    #   - { username: '<user>', password: '<pass>' } # Inline username and password (each at most 255 bytes)

  - name: local-mixed                           # Unique inbound name
    type: mixed                                 # Inbound type: mixed (single port auto-detects HTTP, HTTP CONNECT and SOCKS5 TCP/UDP)
    listen: '127.0.0.1:17897'                   # Listen IP and port [port < 1024 needs root / CAP_NET_BIND_SERVICE]
    # interface-name: eth0                      # [optional] Bind listen and derived UDP sockets to a NIC [requires root / CAP_NET_RAW]
    # fullcone: false                           # [optional] Enable Fullcone endpoint-independent NAT for SOCKS5 direct UDP sessions (default false)
    # users:                                    # [optional] Auth user list
    #   - { user: alice }                       # Reference a global users entry (inline username/password also allowed)

  # - name: local-tproxy                        # [optional] Linux TPROXY transparent proxy inbound (needs external ip rule/route and nftables tproxy rules) [requires root / CAP_NET_ADMIN]
  #   type: tproxy                              # Inbound type: tproxy (enables IP_TRANSPARENT / IPV6_TRANSPARENT) [requires root / CAP_NET_ADMIN]
  #   listen: '127.0.0.1:17899'                 # Transparent intercept listen address and port [requires root / CAP_NET_ADMIN]
  #   # interface-name: eth0                    # [optional] Bind the TPROXY listen socket to a NIC [requires root / CAP_NET_RAW]
  #   allow-tcp: true                           # Enable TCP transparent proxy (default true; at least one of allow-tcp/allow-udp must be on)
  #   allow-udp: true                           # Enable UDP transparent proxy (default true)
  #   max-udp-sessions: 2048                    # Max concurrent UDP sessions (positive integer, default 2048)
  #   fullcone: false                           # Enable Fullcone endpoint-independent NAT for UDP sessions to direct IP targets (default false)

  # - name: local-https                         # [optional] HTTPS proxy inbound
  #   type: https                               # Inbound type: https (TLS-wrapped HTTP/CONNECT proxy)
  #   listen: '127.0.0.1:17892'                 # Listen IP and port [port < 1024 needs root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [optional] Bind the listen socket to a NIC [requires root / CAP_NET_RAW]
  #   # users:                                  # [optional] Basic auth user list
  #   #   - { username: '<user>', password: '<pass>' } # Inline username and password
  #   tls:                                      # HTTPS server certificate config (required)
  #     certs:
  #       - cert-file: ./certs/fullchain.pem    # Server PEM certificate chain path (resolved relative to the config file)
  #         key-file: ./certs/key.pem           # Server PEM private key path (resolved relative to the config file)

  - name: local-ss                              # Unique inbound name
    type: ss                                    # Inbound type: ss (Shadowsocks AEAD plus Calibox proprietary fast ciphers for low-end CPUs)
    listen: '127.0.0.1:17895'                   # Listen IP and port [port < 1024 needs root / CAP_NET_BIND_SERVICE]
    # interface-name: eth0                      # [optional] Bind the listen socket to a NIC [requires root / CAP_NET_RAW]
    cipher: aes-128-gcm                         # Cipher: standard aes-128-gcm | aes-256-gcm | chacha20-ietf-poly1305; Calibox proprietary (incompatible with standard clients) none | plain | chacha8-lite | chacha8-ietf-poly1305 | chacha12-ietf-poly1305
    password: 'passwd'                          # Pre-shared password (may be empty for none/plain; mutually exclusive with user reference)
    # user: alice                               # [variant] Reference a global users password (remove password above)
    allow-udp: true                             # Enable native UDP listener and UoT (UDP-over-TCP) support (default true)
    # tcp-congestion:                           # [optional] Congestion control for accepted TCP connections (tcp / tcp-plug-obfs / ws-plug-v2ray including UoT, Linux/Android only, omitted = system default; same fields as direct.tcp-congestion, incompatible with tcp-plug-sip003 and adtp-*)
    #   algorithm: bbr                          # Congestion algorithm: bbr (default) | brutal | system
    # transport:                                # [optional] Unified transport layer and plugin wrapping (default type: tcp when omitted)
    #   type: tcp                               # [variant 1] Native TCP (default; with allow-udp: true also listens on native UDP on the same port)
    #   config:
    #     tfo: false                            # Enable TCP Fast Open (true / false / auto) (default false)
    # transport:                                # [variant 2] Built-in simple-obfs HTTP/TLS traffic obfuscation transport
    #   type: tcp-plug-obfs                     # Transport type: tcp-plug-obfs
    #   config:                                 # simple-obfs server parameters (key-value object or SIP003 semicolon string)
    #     mode: http                            # Obfuscation mode: http (default) | tls
    #     host: cover.example.org               # Cover Host / SNI domain (optional)
    #     uri: /                                # HTTP obfuscation request path (optional, default /)
    # transport:                                # [variant 3] Built-in v2ray-plugin WebSocket / WSS transport
    #   type: ws-plug-v2ray                     # Transport type: ws-plug-v2ray
    #   config:                                 # v2ray-plugin server parameters (key-value object or SIP003 semicolon string)
    #     mode: websocket                       # Transport mode: fixed to websocket (default websocket)
    #     host: ws.example.org                  # Host header domain to validate (optional; empty means any)
    #     path: /ws                             # WebSocket path (default /)
    #     tls: true                             # Enable server-side TLS at the transport layer (default false)
    #     certificate: ./certs/site.pem         # Server PEM certificate path or inline PEM when tls: true
    #     private-key: ./certs/site.key         # Server PEM private key path or inline PEM when tls: true
    # transport:                                # [variant 4] External standalone-process SIP003 plugin transport
    #   type: tcp-plug-sip003                   # Transport type: tcp-plug-sip003 (interface-name and tcp-congestion not supported)
    #   config:                                 # External SIP003 plugin config
    #     plugin: /usr/local/bin/custom-sip003  # External SIP003 executable name or path
    #     opts: 'server;mode=custom'            # Semicolon string or key-value object passed to SS_PLUGIN_OPTIONS (optional)
    # transport:                                # [variant 5/6/7] Carried over ADTP (Adaptive Datagram Transport Protocol), a loss-resilient multiplexed transport
    #   type: adtp-udp                          # Transport type, pick one: adtp-udp (standard UDP encapsulation, UDP port only, no privileges) | adtp-udp-obfs (UDP with every datagram scrambled by obfs-password, no privileges) | adtp-udp-quic (UDP that looks like QUIC, requires psks and a cipher other than none, no privileges) | adtp-ftcp (Fake-TCP, Linux and Windows, see ftcp-mode) [requires root / administrator or the capabilities listed at ftcp-mode]
    #   config:                                 # ADTP server config
    #     cipher: none                          # Data-plane cipher: none (default, avoids double encryption) | auto | auto-fast | chacha20-poly1305 | aes-128-gcm | chacha8-poly1305 | chacha12-poly1305 | chacha8-lite
    #     psks: []                              # List of 32-byte pre-shared keys (64 hex chars or Base64; at least one when cipher != none, optional for handshake auth when cipher == none)
    #     # obfs-password: '<password>'         # [adtp-udp-obfs only, required] Scrambling password, 4-4096 bytes, the same on both ends
    #     # target: 'www.example.com:443'       # [adtp-udp-quic only, optional] HTTP/3 website for strangers, host:port or a local port (no answer if omitted)
    #     # ftcp-mode: auto                     # [optional, adtp-ftcp only] auto (default, tries raw, driver, tun; Windows supports driver only) | raw [Linux 5.12+, CAP_NET_RAW + CAP_NET_ADMIN] | driver [Linux 5.10+ CAP_BPF + CAP_NET_ADMIN; Windows administrator + WinDivert or ftcp-win.sys] | tun [Linux IPv4 only, CAP_NET_ADMIN and /dev/net/tun] | a list such as [driver, raw], tried in order
    #     # driver-type: default                # [optional, only if ftcp-mode can choose driver] Driver: default (default; eBPF on Linux, WinDivert or ftcp-win.sys on Windows) | ebpf (Linux only)
    #     # driver-iface: eth0                  # [optional, Linux only if ftcp-mode can choose driver] Physical NIC for eBPF TC/XDP attach (auto-detected from the routing table when omitted) [requires root / CAP_BPF + CAP_NET_ADMIN]
    #     # ebpf-object: built-in               # [optional, Linux only if ftcp-mode can choose driver] eBPF object: built-in (default, bundled precompiled adtp_mimic.o) or path to a custom .o file [requires root / CAP_BPF + CAP_NET_ADMIN]
    #     # allow-udp-fallback: false           # [optional, Linux only with ftcp-mode: driver] Accept and reply to native adtp-udp packets on the same UDP port (default false)
    #     max-paths: 8                          # Max validated paths per client connection (1..=8, default 8; set 1 to disable multi-socket/hopping)
    #     # tun-name: adtp0                     # [optional, only if ftcp-mode can choose tun] Dedicated ADTP TUN device name (auto-generated such as adtps<port> when omitted) [requires root / CAP_NET_ADMIN]
    #     # tun-ip: '100.127.250.1/30'          # [optional, only if ftcp-mode can choose tun] Dedicated point-to-point TUN subnet CIDR (IP/xx form, 0.0.0.0 forbidden: /xx is the IPv4 prefix length 1..=30; the host IP before the slash, e.g. .1, is assigned to the kernel-side TUN device, and the adjacent host IP in the same subnet, e.g. .2, is used by the ADTP userspace Fake-TCP stack; auto-allocates a non-conflicting 100.127.x.1/30 when omitted) [requires root / CAP_NET_ADMIN]
    #     # tfo: false                          # [optional, adtp-ftcp only] TCP Fast Open (true / false / auto): handshake and first data in the SYN, needed on both ends (default false)
    #     allow-zero-rtt: true                  # Allow client 0-RTT with first-packet data (default true)
    #     replay-window-ms: 30000               # Handshake anti-replay window in ms (1..=300000, default 30000)
    #     replay-cache-capacity: 65536          # Anti-replay cache capacity in entries (>= 16, default 65536)
    #     mode: fec                             # Default transport mode: fec (default, forward error correction) | retransmit (retransmission only, zero FEC overhead)
    #     dial: 0                               # FEC utility dial (-100..=100, default 0; non-zero only with mode: fec; <0 lowers residual loss, >0 favors throughput)
    #     startup: normal                       # Per-sender startup preset: conservative | normal (default) | aggressive | insane (client controls upload, server controls download)
    #     # startup-overrides:                  # [optional] Per-sender startup overrides (requires auto/bbr3 and ml-startup: false; omitted fields keep startup preset, unknown keys error)
    #     #   # --- Common (5 fields, FEC & Retransmit) ---
    #     #   initial-cwnd-kib: 32              # Initial congestion window KiB (6..=1024)
    #     #   initial-pacing-mib-s: 80          # Initial pacing rate MiB/s (1..=1024)
    #     #   ack-growth-percent: 150           # Window growth per byte ACKed in percent (1..=800, 100 = 1.0x)
    #     #   warm-cap-kib: 1024                # Send-history warm-start window cap KiB (6..=32768, must be >= final initial cwnd)
    #     #   probe-limit-percent: 110          # Cold-start ACK-spacing rate cap percent (0..=400; 0 disables)
    #     #   # --- mode: fec only (8 fields) ---
    #     #   fec-warm-percent: 90              # Historical bandwidth initial validation ratio (1..=100; capped at 80% under shallow limiter; skips normal fec-full when set)
    #     #   fec-reopen-percent: 120           # Delivery-rate ratio threshold to reopen fast ACK growth (100..=400)
    #     #   fec-slow-percent: 65              # Slow-delivery threshold for early brake (1..=100)
    #     #   fec-slow-delay-us: 3000           # Queueing-delay delta threshold for early brake in us (1..=15000)
    #     #   fec-max-rounds: 12                # Max cold-start rounds (1..=64)
    #     #   fec-validation-rounds: 3          # Warm-start validation rounds (1..=8)
    #     #   fec-validation-growth-percent: 20 # Per-byte window growth during warm validation (0..=100)
    #     #   fec-validation-cap-percent: 120   # BDP window cap during warm validation (100..=200)
    #     #   # --- mode: retransmit only (9 fields) ---
    #     #   # retx-warm-percent: 80           # Local send-history rate scaling percent (1..=100)
    #     #   # retx-warm-bdp-percent: 90       # Local send-history BDP window percent (1..=200)
    #     #   # retx-warm-cap-mb-s: 100         # Local send-history rate cap MB/s (1..=1024)
    #     #   # retx-pacing-gain-percent: 250   # BBR3 STARTUP pacing gain percent (100..=800)
    #     #   # retx-cwnd-gain-percent: 220     # BBR3 STARTUP cwnd gain percent (100..=800)
    #     #   # retx-progress-percent: 115      # STARTUP bandwidth growth threshold percent (101..=200)
    #     #   # retx-stall-rounds: 4            # STARTUP low-growth exit rounds (1..=32)
    #     #   # retx-flight-limit-percent: 150  # STARTUP in-flight cap percent (0..=800; 0 adds no cap)
    #     #   # retx-early-brake: true          # Early queueing brake toggle (bool)
    #     # fec:                                # [optional] Fine-grained FEC parameters (effective when mode: fec)
    #     #   policy: auto                      # Redundancy policy: auto (default, adaptive) | fixed | off
    #     #   max-window: 64                    # Max coding window in packets (1..=64, default 64)
    #     #   recovery: analytic                # Redundancy rule when policy: auto: analytic (default) | legacy | delay-model | online | neural
    #     #   overhead-price-milli: 250         # Price of redundancy in the cost model in thousandths (higher sends less redundancy, default 250)
    #     #   exogenous-delay-filter: true      # Exclude rate-independent exogenous jitter from queue delay estimates (default true)
    #     #   fixed-redundancy-bps: 2000        # Fixed redundancy in basis points when policy: fixed (0..=10000, default 2000 = 20%)
    #     # congestion:                         # [variant] Retransmit-only congestion control (allowed only with mode: retransmit; non-default values are rejected in fec mode)
    #     #   algo: auto                        # Congestion algorithm: auto (default) | bbr3 | copa | brutal-guarded | brutal
    #     #   warm-start: true                  # Enable local send-history warm start (default true)
    #     #   rx-warm-start: true               # Enable reverse receive-history warm-start hint (default true)
    #     #   ml-startup: false                 # Enable ML dynamic startup tier selection (default false; disables startup-overrides)
    #     #   up-bps: 13107200                  # brutal / brutal-guarded target send rate (bytes/s, default 13107200, about 100 Mbps)
    #     #   down-bps: 26214400                # brutal / brutal-guarded target receive rate (bytes/s, default 26214400, about 200 Mbps)
    #     #   guard-delay-ms: 45                # brutal-guarded queuing-delay guard in ms (1..=5000, default 45)
    #     max-rate-bps: 0                       # Ceiling of the local sending rate in bytes/s (0 = unlimited, or 16384..=400000000, default 0)
    #     mtu:                                  # ADTP packet MTU budget
    #       initial: 1380                       # Initial probe MTU (>= 1200, default 1380)
    #       max: 1460                           # Max allowed MTU (initial..=9000, default 1460)
    #     # perf:                               # [optional] Per-node field overrides of the ADTP window and memory-pool parameters derived from global perf
    #     #   profile: balanced                 # Node preset: low-memory | balanced (default) | max-throughput
    #     #   gf256-fec: auto                   # GF(256) SIMD mode: auto (default) | scalar | simd
    #     #   checksum: auto                    # Checksum SIMD mode: auto (default) | scalar | simd
    #     #   conn-window: 4194304              # Connection-level receive window in bytes (>= 65536, balanced default 4194304)
    #     #   stream-window: 1048576            # Per-stream receive window in bytes (>= 16384 and <= conn-window, balanced default 1048576)
    #     #   fec-max-window: 32                # FEC window upper bound (1..=64, balanced default 32)
    #     #   replay-window-packets: 2048       # Data packet anti-replay sliding window in packets (>= 64, balanced default 2048)
    #     #   slab-pool-bytes: 2097152          # Packet buffer pool size cap in bytes (balanced default 2097152)
    #     max-streams: 256                      # Max concurrent multiplexed streams per connection (>= 1, default 256)
    #     max-datagram-size: 1200               # Max payload bytes per datagram (default 1200)
    #     keepalive-interval-sec: 15            # Keepalive probe interval in seconds (5..=120, default 15)
    #     idle-timeout-sec: 120                 # Idle disconnect timeout in seconds (>= keepalive-interval-sec, default 120)
    #     algo-switch-caps: 7                   # Dynamic algorithm negotiation capability bitmask (default 7)
    #     path-cache-capacity: 256              # Capacity of the per-peer-IP path history profile cache (0 disables, default 256)
    #     path-cache-ttl-secs: 1800             # Path history profile cache TTL in seconds (default 1800)
    #     supported-versions: [2]               # List of negotiable ADTP protocol versions (default [2])

  # - name: local-ss2022                        # [optional] Shadowsocks 2022 inbound
  #   type: ss2022                              # Inbound type: ss2022 (SIP022 anti-replay AEAD plus Calibox proprietary fast variants)
  #   listen: '127.0.0.1:17896'                 # Listen IP and port [port < 1024 needs root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [optional] Bind the listen socket to a NIC [requires root / CAP_NET_RAW]
  #   cipher: 2022-blake3-aes-128-gcm           # Cipher: standard 2022-blake3-aes-128-gcm(16B) | 2022-blake3-aes-256-gcm(32B) | 2022-blake3-chacha20-poly1305(32B); Calibox proprietary (16B/32B both allowed) 2022-blake3-none | 2022-blake3-chacha8-lite | 2022-blake3-chacha8-poly1305 | 2022-blake3-chacha12-poly1305
  #   password: '<Base64 key>'                  # Single Base64-encoded master key (or use user: alice to reference a global user)
  #   allow-udp: true                           # Enable native UDP and UoT (default true)
  #   # transport:                              # [optional] Unified transport layer (tcp | tcp-plug-obfs | ws-plug-v2ray | tcp-plug-sip003 | adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp; fields as in local-ss)

  # - name: local-hy2                           # [optional] Hysteria 2 (QUIC/HTTP3) inbound
  #   type: hy2                                 # Inbound type: hy2
  #   listen: '127.0.0.1:17893'                 # Primary UDP listen address and port [port < 1024 needs root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [optional] Bind the UDP listen socket to a NIC [requires root / CAP_NET_RAW]
  #   users:                                    # Client auth password list (at least one)
  #     - auth: 'user_1'                        # Inline client auth password
  #     # - user: alice                         # [variant] Reference a global users password
  #   allow-udp: true                           # Allow UDP traffic forwarding over QUIC Datagram (default true)
  #   udp-idle-timeout: 60                      # Inbound UDP session idle timeout in seconds (2..=600, 0 uses default 60)
  #   tls:                                      # Server TLS certificates and optional mutual auth config
  #     # alpn: [h3]                            # [optional] Custom ALPN list (default [h3])
  #     # client-ca-file: ./certs/client-ca.pem # [optional] CA file path enabling client certificate verification (mTLS; mutually exclusive with client-ca)
  #     # client-ca: ['<CA PEM line>']         # [variant] Inline client CA PEM lines (mutually exclusive with client-ca-file)
  #     certs:                                  # Server certificate list (exact/single-level wildcard SNI matching; falls back to the first entry on no match)
  #       - cert-file: ./certs/fullchain.pem    # Certificate chain PEM file path (mutually exclusive with inline cert)
  #         key-file: ./certs/key.pem           # Private key PEM file path (mutually exclusive with inline key)
  #         # server-names: [a.example.org, '*.a.example.org'] # [optional] Explicit SNI names to match (auto-extracted from certificate SAN/CN when omitted)
  #         # cert: ['<cert PEM line>']      # [variant] Inline certificate chain PEM lines (remove cert-file)
  #         # key: ['<key PEM line>']        # [variant] Inline private key PEM lines (remove key-file)
  #   security:                                 # Transport camouflage and obfuscation (pick one of none | obfs | masque, default none)
  #     type: masque                            # Camouflage mode: masque (unauthenticated HTTP/3 requests get a decoy site response)
  #     config:                                 # masque decoy content config
  #       type: string                          # Decoy subtype: string (fixed text response)
  #       status-code: 200                      # HTTP status code (200..=599 except 233, default 200)
  #       headers:                              # Custom response header map
  #         content-type: 'text/plain; charset=utf-8' # Response Content-Type header
  #       content: 'Hello from calibox-core'    # Fixed response body
  #   # security:                               # [variant] No obfuscation, return 404 by default
  #   #   type: none                            # No extra obfuscation
  #   # security:                               # [variant] Salamander UDP packet obfuscation (client must match)
  #   #   type: obfs                            # Enable UDP payload obfuscation
  #   #   config:                               # Salamander parameters
  #   #     type: salamander                    # Obfuscation algorithm: fixed to salamander
  #   #     password: '<obfs password>'     # Shared obfuscation password, 4..=4096 bytes
  #   #     max-packet-size: 1350               # Optional max outer UDP packet size (1208..=65507)
  #   # security:                               # [variant] masque 404 empty response, or static directory / reverse proxy camouflage
  #   #   type: masque                          # Enable HTTP/3 camouflage
  #   #   config:                               # Decoy source config (pick one of 404 / file / proxy below)
  #   #     type: '404'                         # Always return HTTP 404
  #   #   # config: { type: file, dir: ./www }  # [variant] Serve a local static web directory (index.html auto-detected)
  #   #   # config:                             # [variant] Reverse proxy to an upstream HTTP/1.1 site
  #   #   #   type: proxy                       # Reverse proxy camouflage
  #   #   #   url: 'http://127.0.0.1:1444'      # Upstream origin URL (http://, https://, unix:/path.sock supported)
  #   #   #   rewrite-host: false               # Rewrite the Host header to the upstream origin hostname (default false)
  #   #   #   x-forwarded: false                # Inject X-Forwarded-For / Proto headers (default false)
  #   #   #   disable-cert-verify: false        # Skip certificate verification for an HTTPS upstream origin (default false)
  #   ext:                                      # [optional] Beyond the basic Hysteria 2 protocol
  #     send-earlydata: false                   # Allow QUIC 0-RTT handshake (default false)
  #     # hop-ports: '20000-20010'              # [optional] Port-hopping extra UDP listen port set (expands to at most 256 sockets) [needs root / CAP_NET_BIND_SERVICE if it includes ports < 1024]
  #   quic:                                     # QUIC transport and congestion control parameters
  #     congestion: bbr                         # Congestion algorithm: bbr (default) | cubic | reno | brutal | force-brutal
  #     bbr-profile: standard                   # BBR tuning profile (only with congestion: bbr): standard (default) | aggressive | conservative
  #     # congestion: brutal                    # [variant] Constant-rate Brutal (or force-brutal, which ignores the peer downlink cap; remove congestion/bbr-profile above, and cwnd cannot be set)
  #     # brutal:                               # Brutal rate parameters (only with congestion: brutal / force-brutal)
  #     #   up: 64 Mbps                         # Local send target bandwidth (required for force-brutal; at least one of up/down in brutal mode)
  #     #   down: 32 Mbps                       # Local receive bandwidth cap advertised to the peer
  #     #   disable-loss-compensation: false    # Disable loss-rate compensation (default false, compensates up to 60% loss / 2.5x rate)
  #     init-stream-receive-window: 1048576     # Initial per-stream receive window in bytes (0 uses default, non-zero >= 16384 and <= max)
  #     max-stream-receive-window: 1048576      # Max per-stream receive window in bytes (0 uses default, non-zero >= 16384)
  #     init-connection-receive-window: 8388608 # Initial connection receive window in bytes (0 uses default, non-zero >= 16384 and <= max)
  #     max-connection-receive-window: 8388608  # Max connection receive window in bytes (0 uses default, non-zero >= 16384)
  #     max-idle-timeout: 30                    # Idle timeout in seconds (4..=120, 0 uses default 30)
  #     keep-alive-period: 10                   # Keepalive frame interval in seconds (2..=60, 0 disables)
  #     max-incoming-streams: 128               # Max bidirectional streams the peer may open concurrently per connection (8..=1073741824)
  #     # cwnd: 32                              # [optional] Initial congestion window in packets (4..=20000, 0 uses default; cannot be combined with brutal/force-brutal)
  #     # udp-mtu: 1350                         # [optional] QUIC UDP payload MTU cap (1200..=1452; reduced by 8 bytes when obfs is enabled)
  #     disable-path-mtu-discovery: false       # Disable path MTU discovery (default false)
  #     disable-gso: false                      # Disable UDP GSO batched send offload (default false)
  #     disable-chrome-parrot: true             # Chrome QUIC fingerprint mimicry switch (client-side only; server must keep true or omit)

  # - name: local-tuic                          # [optional] TUIC v5 (QUIC) inbound
  #   type: tuic                                # Inbound type: tuic
  #   listen: '127.0.0.1:17898'                 # Listen UDP address and port (port lists/ranges supported) [port < 1024 needs root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [optional] Bind the UDP listen socket to a NIC [requires root / CAP_NET_RAW]
  #   users:                                    # Client authentication user list (at least one; uuid must be unique)
  #     - uuid: '<user UUID>'                   # User UUID (required)
  #       password: '<password>'                # User password (optional, defaults to empty string)
  #       # name: alice                         # [optional] User name label for accounting and rules
  #     # - user: alice                         # [variant] Reference a global user's uuid and password
  #   allow-udp: true                           # Allow UDP forwarding (default true; adapts automatically to native Datagram, quic uni-streams, or UoT)
  #   udp-idle-timeout: 60s                     # UDP session idle timeout (integer seconds or duration string such as 30s/1m, default 60s)
  #   auth-timeout: 3s                          # Deadline for the client to complete authentication (default 3s)
  #   congestion-control: cubic                 # QUIC congestion controller: cubic (default) | bbr | new_reno
  #   zero-rtt-handshake: false                 # Allow QUIC 0-RTT handshakes (default false)
  #   heartbeat: 10s                            # TUIC heartbeat interval (default 10s)
  #   idle-timeout: 30s                         # QUIC connection idle close timeout (default 30s)
  #   # keep-alive-period: 10s                  # [optional] QUIC transport keep-alive interval (0 or omitted disables)
  #   stream-receive-window: 8MiB               # Per-stream receive window (integer bytes or size string, default 8MiB)
  #   connection-receive-window: 20MiB          # Connection receive window (integer bytes or size string, default 20MiB)
  #   max-concurrent-streams: 1024              # Max concurrent streams the peer may open per connection (default 1024)
  #   # initial-packet-size: 1200               # [optional] Initial QUIC packet size (>= 1200)
  #   disable-path-mtu-discovery: false         # Disable path MTU discovery (default false)
  #   tls:                                      # Server TLS certificate config (required; same fields as local-hy2.tls)
  #     alpn: [h3]                              # Optional ALPN list (unrestricted when omitted; match the client, e.g. [h3])
  #     # client-ca-file: ./certs/client-ca.pem # [optional] Client certificate verification (mTLS) CA file (or inline client-ca)
  #     certs:                                  # Server certificate list (at least one)
  #       - cert-file: ./certs/fullchain.pem    # Certificate chain PEM path (or inline cert)
  #         key-file: ./certs/key.pem           # Private key PEM path (or inline key)

  # - name: local-anytls                        # [optional] AnyTLS (TCP/TLS multiplexing and length padding) inbound
  #   type: anytls                              # Inbound type: anytls
  #   listen: '127.0.0.1:17889'                 # Listen TCP address and port (port lists/ranges supported) [port < 1024 needs root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [optional] Bind the listen socket to a NIC [requires root / CAP_NET_RAW]
  #   users:                                    # Client authentication user list (at least one; password must be unique)
  #     - password: '<password>'                # Client password (required)
  #       # name: alice                         # [optional] User name label for accounting and rules
  #     # - user: alice                         # [variant] Reference a global user's password
  #   allow-udp: true                           # Allow UDP forwarding over UoT (default true)
  #   tfo: false                                # Enable TCP Fast Open (true / false / auto) (default false)
  #   # tcp-congestion:                         # [optional] Accepted TCP connection congestion control (Linux/Android only; same fields as direct.tcp-congestion)
  #   #   algorithm: bbr                        # Congestion algorithm: bbr (default) | brutal | system
  #   # padding-scheme:                         # [optional] Custom padding scheme lines sent to clients (defaults to the built-in protocol scheme)
  #   #   - 'stop=8'
  #   #   - '0=30-30'
  #   #   - '1=100-400'
  #   # fallback: '127.0.0.1:8080'              # [optional] Fallback target on auth failure ('host:port' or { server, port }; disconnects when omitted)
  #   # fallback-for-alpn:                      # [optional] Per-ALPN fallback targets (requires tls)
  #   #   h2: '127.0.0.1:8081'
  #   tls:                                      # Server TLS config (omitted = plaintext, only behind a TLS reverse proxy)
  #     # alpn: [h2, http/1.1]                  # [optional] ALPN protocol list
  #     # client-ca-file: ./certs/client-ca.pem # [optional] mTLS client root CA file (or inline client-ca)
  #     certs:                                  # Server certificate list (at least one)
  #       - cert-file: ./certs/fullchain.pem    # Certificate chain PEM path (or inline cert)
  #         key-file: ./certs/key.pem           # Private key PEM path (or inline key)

  # - name: local-tsubasa                       # [optional] Tsubasa v2 inbound (requires --features tsubasa build)
  #   type: tsubasa                             # Inbound type: tsubasa
  #   listen: '0.0.0.0:443'                     # Listen address (UDP / Linux FakeTCP)
  #   password: '<shared password>'             # Shared password (or users: [{ name, password }])
  #   transport: auto                           # Transport: udp (default) | faketcp | auto (faketcp/auto Linux only) [needs CAP_NET_RAW + CAP_NET_ADMIN]
  #   look: quic                                # Mimicry mode: none (default) | quic | tls (server auto-detects client framing)
  #   look-site: 'cover.example.org:443'        # [optional] Cover target for stranger UDP/TCP connections (defaults to learned public SNI:443)
  #   allow-udp: true                           # Whether to relay inner UDP (default true)

  # - name: local-wg                            # [optional] WireGuard inbound (runs in user space, no network interface)
  #   type: wireguard                           # Inbound type: wireguard
  #   listen: '0.0.0.0:51820'                   # Listen address (UDP)
  #   private-key: '<server private key>'       # Server private key (wg genkey)
  #   mtu: 1420                                 # Tunnel MTU (1280..=9000, default 1420)
  #   forward-icmp: blackhole                   # Ping handling: blackhole (default) | local | route
  #   fullcone: false                           # Whether to use Fullcone NAT (default false)
  #   peers:                                    # Clients (at least one)
  #     - public-key: '<client public key>'     # Client public key
  #       allowed-ips: [10.0.0.2/32]            # Tunnel addresses of the client; other sources are dropped
  #       preshared-key: '<Base64 key>'         # [optional] Preshared key (wg genpsk)
  #       persistent-keepalive: 0               # Keepalive interval (seconds, default 0, off)

  # - name: local-lfp                           # [optional] LFP inbound (the kernel forwards IP packets, Linux only) [needs CAP_NET_ADMIN]
  #   type: lfp                                 # Inbound type: lfp
  #   listen: '0.0.0.0:443'                     # Listen address
  #   users:                                    # Users (at least one)
  #     - uuid: '<user UUID>'                   # User UUID (or user: alice to refer to a global user)
  #   pool: [10.213.0.0/16]                     # Private networks for the tunnels (default [10.213.0.0/16], plus at most one IPv6 network)
  #   allow-private: false                      # Whether clients can reach the server's private networks (default false)
  #   unsent-buffer: 48KiB                      # Most unsent data in the outer socket (default 48KiB, range 4KiB-4MiB)
  #   transport: { type: tcp }                  # Transport, written as in the VLESS inbound (reality without flow and ext)

  # - name: local-vless                         # [optional] VLESS inbound (DirTLS REALITY, standard REALITY, TLS, WS, WSS, TCP, ADTP)
  #   type: vless                               # Inbound type: vless
  #   listen: '127.0.0.1:17894'                 # Listen address and port (UDP for adtp-udp / adtp-udp-obfs / adtp-udp-quic, Fake-TCP for adtp-ftcp, TCP otherwise) [port < 1024 needs root / CAP_NET_BIND_SERVICE]
  #   # interface-name: eth0                    # [optional] Bind the listen socket to a NIC [requires root / CAP_NET_RAW]
  #   decryption: none                          # VLESS inner decryption: none (default) or post-quantum mlkem768x25519plus.native.600s.<server private key...>
  #   allow-udp: true                           # Allow UDP forwarding via XUDP / VLESS Mux (default true)
  #   users:                                    # Authorized user list (at least one)
  #     - uuid: '<user 1 UUID>'                 # User VLESS UUID (or write user: alice to reference a global user)
  #     - uuid: '<user 2 UUID>'                 # Second user VLESS UUID
  #       transconf-override:                   # [optional] Per-user Vision overrides (only for reality)
  #         flow: xtls-rprx-vision              # Override flow control mode (xtls-rprx-vision, or '' for no Vision)
  #         ext:                                # [optional] Not compatible with mainstream protocols (needs Vision)
  #           vision-seed:                      # Override this user's Vision padding seed
  #             packets: 1                      # Packets processed in the padding phase (1..=64)
  #   transport:                                # Transport layer config (plain tcp when omitted)
  #     type: reality                           # Transport type: reality (ext.dirtls turns on DirTLS; remove ext for a standard Xray peer)
  #     config:                                 # REALITY + Vision server parameters
  #       tfo: false                            # Enable TCP Fast Open (true / false / auto) (default false)
  #       flow: xtls-rprx-vision                # Flow control: omitted (no Vision, never copied directly) | xtls-rprx-vision
  #       server-name: cover.example.org        # Single allowed borrowed SNI domain (mutually exclusive with server-names)
  #       # server-names: [cover.example.org, alt.example.org] # [variant] List of allowed borrowed SNI domains (remove server-name)
  #       target: 'cover.example.org:443'       # Real target address used for handshake fallback and certificate template borrowing
  #       private-key: '<X25519 private key>' # REALITY X25519 server private key (Base64URL)
  #       # mldsa65-seed: '<ML-DSA-65 seed>'  # [optional] 32-byte Base64URL seed for post-quantum certificate signing (must differ from private-key)
  #       short-ids: ['<short-id 1>', '']       # Allowed short-id list (even-length hex, 0..=16 chars, at most 16 entries; mutually exclusive with short-id)
  #       # short-id: '<single short-id>'  # [variant] Single allowed short-id (remove short-ids)
  #       max-time-diff: 60000                  # Max allowed client timestamp skew in ms (optional)
  #       ver-limit:                            # [optional] Client version admission limits (transparently falls back to target if not met)
  #         enable: true                        # Enable version check (default true)
  #         min: '1.8.0'                        # Minimum allowed client version (1..=3 segments, each 0..=255 decimal)
  #         max: '26.3.27'                      # Maximum allowed client version
  #       xver: 0                               # PROXY protocol version when falling back to target: 0 off (default) | 1 | 2
  #       fallbacks:                            # [optional] Custom fallback targets routed by SNI / ALPN / first-packet path
  #         - name: cover.example.org           # Optional SNI domain to match (any SNI when omitted)
  #           # alpn: h2                        # [optional] TLS ALPN protocol name to match
  #           # path: /                         # [optional] Plaintext first-packet path prefix to match (must start with /)
  #           dest: '127.0.0.1:8443'            # Fallback forward target (host:port or unix path)
  #           xver: 1                           # PROXY protocol version for this fallback: 0 (default) | 1 | 2
  #           rxcap:                            # [optional] Client upload rate limit for fallback connections
  #             after: 64 KiB                   # Initial byte threshold exempt from limiting
  #             rate: 1 MiB/s                   # Sustained rate limit (B..TiB/s or bps..Tbps supported)
  #             burst-rate: 2 MiB/s             # Burst token bucket rate
  #           txcap:                            # [optional] Server download rate limit for fallback connections
  #             after: 64 KiB                   # Initial byte threshold exempt from limiting
  #             rate: 16 Mbps                   # Sustained rate limit
  #             burst-rate: 32 Mbps             # Burst token bucket rate
  #       ext:                                  # [optional] Not compatible with mainstream protocols (needs Vision)
  #         dirtls:
  #           enable: true                      # Whether to use DirTLS (default false)
  #           secret: '<DirTLS secret>'         # DirTLS secret (same on both ends, may stay while DirTLS is off)
  #         vision-seed:                        # [optional] XTLS Vision handshake-phase length and timing padding
  #           packets: 2                        # Initial packets to pad (0..=64)
  #           regular-min: 8                    # Min random padding bytes for regular packets (0..=2048)
  #           regular-max: 16                   # Max random padding bytes for regular packets (regular-min..=2048, default 256)
  #           long-min: 16                      # Min random padding bytes for long packets (0..=2048)
  #           long-max: 32                      # Max random padding bytes for long packets (long-min..=2048, default 512)
  #           delay-min-ms: 0                   # Random delay lower bound in ms (0..=100)
  #           delay-max-ms: 1                   # Random delay upper bound in ms (delay-min-ms..=100)
  #           interval-ms: 1                    # Fragment send interval in ms (0..=100)
  #           scheme: ['0=128-256', '1=256', 'stop=2'] # Exact per-packet frame size ranges and stop count by packet index (0..=63, size <= 8192)
  #       # tcp-congestion:                     # [optional] Per-connection TCP congestion control (independent per side; omitted = bbr on dirtls, system default on plain reality)
  #       #   algorithm: bbr                    # Algorithm: bbr (default) | brutal | system
  #       #   prefer: ebpf                      # Backend preference: ebpf (default) | kernel (mutual fallback; keeps OS default if neither works)
  #       #   bbr-profile: standard             # eBPF BBR profile: conservative | standard (default) | aggressive | insane
  #       #   warm-start: true                  # Enable per-path send/receive history warm start (default true, eBPF only)
  #       #   ecn: auto                         # eBPF BBR response to ECN marks: auto (default, per profile) | off (ignore marks)
  #       #   # brutal-rate: 100 Mbps           # [required for algorithm: brutal] Target pacing rate (500 Kbps..=1 Tbps)
  #       #   # brutal-cwnd-gain: 2.0           # [optional for algorithm: brutal] cwnd gain (0.5..=8.0, default 2.0)
  #       #   # bbr-overrides:                  # [optional, algorithm: bbr + eBPF only] Per-connection overrides; omitted keeps profile default, explicit 0 applies; never mutates shared profile or follows later ctl.py set
  #       #   #   startup-pacing-gain: 3.0      # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   startup-cwnd-gain: 2.25       # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   drain-gain: 0.35              # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   cwnd-gain: 2.0                # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   probe-up-gain: 1.25           # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   probe-down-gain: 0.75         # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   full-bw-thresh: 1.25          # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   extra-acked-gain: 1.0         # Multiplier (<= 16, rounded to 1/256, rounded 0 allowed)
  #       #   #   full-bw-cnt: 3                # Consecutive rounds without significant growth (1..=255)
  #       #   #   startup-loss-pct: 2           # Startup early-exit loss threshold percent (0..=100)
  #       #   #   loss-thresh-pct: 2            # Steady-state non-probe loss trigger percent (0..=100)
  #       #   #   min-rtt-win-ms: 10000         # Min-RTT filter window ms (1..=3600000)
  #       #   #   probe-rtt-ms: 200             # ProbeRTT duration ms (0..=60000)
  #       #   #   cwnd-min-target: 4            # Min congestion window packets (1..=65535)
  #       #   #   warm-cwnd-cap: 768            # Send-history warm-start cwnd cap packets (0..=4294967295; 0 removes profile cap)
  #       #   #   warm-rx-cwnd-cap: 32          # Receive-only warm-start cwnd cap packets (0..=4294967295; 0 disables expansion)
  #       #   #   warm-pacing-pct: 100          # Warm-start initial pacing percent (0..=1000)
  #       #   #   warm-bdp-pct: 100             # Warm-start initial BDP window percent (0..=1000)
  #       #   #   warm-rounds: 1                # Max warm-start rounds (0..=255)
  #       #   #   downgrade-pct: 75             # Delivery ratio percent triggering peak downgrade (0..=100)
  #       #   #   ecn-classic-cut-pct: 15       # Inflight cut per classic ECN event (0..=90; 0 disables)
  #       #   #   ecn-factor-pct: 33            # AccECN inflight cut factor (0..=100; 0 disables)
  #       #   #   ecn-thresh-pct: 50            # AccECN mark share that ends a probe (0..=100; 0 disables)
  #   # transport:                              # [variant] Plain TCP transport (all non-REALITY transports must omit users[].transconf-override)
  #   #   type: tcp                             # Plain TCP (suited to VLESS post-quantum decryption)
  #   # transport:                              # [variant] Plaintext WebSocket transport
  #   #   type: ws                              # WebSocket transport
  #   #   config:                               # WS parameters
  #   #     path: /ws                           # WebSocket path (must start with /, default /)
  #   #     headers: { Host: ws.example.org }   # HTTP headers to validate/add
  #   #     max-early-data: 2048                # Optional 0-RTT Early Data byte limit (1..=65536)
  #   #     early-data-header-name: Sec-WebSocket-Protocol # Request header carrying Early Data (default Sec-WebSocket-Protocol)
  #   # transport:                              # [variant] Standard server TLS transport
  #   #   type: tls                             # Standard TLS transport
  #   #   config:                               # Server TLS parameters (same structure as HY2 tls)
  #   #     alpn: [h2, http/1.1]                # Optional ALPN protocol list
  #   #     # client-ca-file: ./certs/client-ca.pem # [optional] mTLS client root certificate file (or use inline client-ca)
  #   #     certs:                              # Server certificate list
  #   #       - cert-file: ./certs/fullchain.pem # Certificate PEM path (or inline cert)
  #   #         key-file: ./certs/key.pem       # Private key PEM path (or inline key)
  #   #         # server-names: [vless.example.org] # [optional] SNI names to match
  #   # transport:                              # [variant] WebSocket over TLS (WSS) transport
  #   #   type: wss                             # WSS transport
  #   #   config:                               # WSS parameters
  #   #     path: /wss                          # WebSocket path (default /)
  #   #     headers: { Host: wss.example.org }  # HTTP header map
  #   #     # max-early-data: 2048              # [optional] Early Data byte limit (1..=65536)
  #   #     # early-data-header-name: Sec-WebSocket-Protocol # [optional] Early Data header name
  #   #     tls:                                # Server TLS config (required)
  #   #       alpn: [http/1.1]                  # ALPN list
  #   #       certs:                            # Server certificate list
  #   #         - { cert-file: ./certs/fullchain.pem, key-file: ./certs/key.pem } # Certificate and private key paths
  #   # transport:                              # [variant] XHTTP transport (fields aligned with Xray xhttpSettings, kebab-case)
  #   #   type: xhttp                           # XHTTP transport
  #   #   config:                               # XHTTP server parameters (1-to-1 with Xray splithttp, see /en/docs/protocols/dirtls)
  #   #     host: xhttp.example.org             # [optional] Request Host to validate
  #   #     path: /xhttp                        # Path prefix (default /)
  #   #     mode: auto                          # auto (default, accepts all modes) | packet-up | stream-up | stream-one
  #   #     # headers: { X-Custom: value }      # [optional] Custom response headers
  #   #     # x-padding-bytes: '100-1000'       # [optional] Padding length range (int, 'from-to', or { from, to })
  #   #     # x-padding-obfs-mode: false        # [optional] Enable enhanced padding obfuscation mode
  #   #     # x-padding-key: x_padding          # [optional] Padding parameter key name
  #   #     # x-padding-header: Referer         # [optional] HTTP header carrying padding
  #   #     # x-padding-placement: queryInHeader # [optional] Padding placement (queryInHeader | query | header | cookie)
  #   #     # x-padding-method: repeat-x        # [optional] Padding generation method
  #   #     # uplink-http-method: POST          # [optional] Uplink HTTP method
  #   #     # session-id-placement: path        # [optional] Session ID placement (path | query | header | cookie)
  #   #     # session-id-key: ''                # [optional] Session ID key name
  #   #     # session-id-table: ''              # [optional] Session ID character table
  #   #     # session-id-length: '16-32'        # [optional] Session ID length range
  #   #     # seq-placement: path               # [optional] Sequence number placement (path | query | header | cookie)
  #   #     # seq-key: ''                       # [optional] Sequence number key name
  #   #     # uplink-data-placement: body       # [optional] Uplink data placement (body | header | cookie)
  #   #     # uplink-data-key: ''               # [optional] Uplink data key name
  #   #     # uplink-chunk-size: 0              # [optional] Uplink chunk size range
  #   #     # no-grpc-header: false             # [optional] Omit gRPC-style response headers
  #   #     # no-sse-header: false              # [optional] Omit SSE response headers
  #   #     # sc-max-each-post-bytes: 1000000   # [optional] Max bytes per POST range
  #   #     # sc-min-posts-interval-ms: 30      # [optional] Min interval between POSTs range (ms)
  #   #     # sc-max-buffered-posts: 30         # [optional] Server max out-of-order buffered POSTs
  #   #     # sc-stream-up-server-secs: '20-80' # [optional] Server stream-up single-stream duration range (secs)
  #   #     # server-max-header-bytes: 0        # [optional] Server max request header bytes
  #   #     # h2-params:                        # [optional] HTTP/2 server tuning (durations in seconds)
  #   #     #   max-concurrent-streams: 250     # Max concurrent streams
  #   #     #   max-decoder-header-table-size: 4096 # HPACK decoder dynamic table size
  #   #     #   max-encoder-header-table-size: 4096 # HPACK encoder dynamic table size
  #   #     #   max-read-frame-size: 16384      # Max read frame size in bytes
  #   #     #   max-receive-buffer-per-connection: 1048576 # Connection-level receive window
  #   #     #   max-receive-buffer-per-stream: 262144 # Stream-level receive window
  #   #     #   send-ping-timeout: 15           # Send PING timeout (secs)
  #   #     #   ping-timeout: 15                # PING ACK wait timeout (secs)
  #   #     #   write-byte-timeout: 0           # Compatibility field (parsed)
  #   #     #   permit-prohibited-cipher-suites: false # Compatibility field (parsed)
  #   #     tls:                                # [optional] Server TLS (plaintext HTTP/1.1 + h2c when omitted; may sit behind a reverse proxy)
  #   #       alpn: [h2, http/1.1]              # ALPN list
  #   #       certs:                            # Server certificate list
  #   #         - { cert-file: ./certs/fullchain.pem, key-file: ./certs/key.pem } # Certificate and private key paths
  #   # transport:                              # [variant] VLESS over ADTP multiplexed loss-resilient transport
  #   #   type: adtp-udp                        # Transport type: adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp [requires root]
  #   #   config:                               # ADTP server config (full fields as in local-ss ADTP transport.config, incl. allow-udp-fallback/congestion/path-cache-*/algo-switch-caps/supported-versions)
  #   #     cipher: none                        # Data-plane cipher (default none)
  #   #     mode: fec                           # Transport mode: fec (default) | retransmit
  #   #     startup: normal                     # Per-sender startup preset: conservative | normal (default) | aggressive | insane
  #   #     # startup-overrides: {}             # [optional] Per-sender startup overrides (all 22 fields documented on inbound local-ss)
  #   #     # congestion:                       # [variant, mode: retransmit only] Congestion & warm-start parameters (same as inbound local-ss)
  #   #     #   algo: auto                      # auto (default) | bbr3 | copa | brutal-guarded | brutal
  #   #     #   warm-start: true                # Local send-history warm start (default true)
  #   #     #   rx-warm-start: true             # Reverse receive-history warm-start hint (default true)
  #   #     #   ml-startup: false               # ML dynamic startup tier selection (default false; disables startup-overrides)

outbounds:                                      # Outbound node list (DIRECT and REJECT are always built in; declare here to override their parameters)
  - name: DIRECT                                # Outbound name (overrides built-in DIRECT behavior; multiple direct nodes bound to different NICs may also be created)
    type: direct                                # Outbound type: direct (dial locally)
    # interface-name: eth0                      # [optional] Bind the direct outbound to a NIC (SO_BINDTODEVICE; supported by all outbounds except reject) [requires root / CAP_NET_RAW]
    # bind-address: '198.51.100.2'              # [optional] Bind outbound unicast source IP (single string or dual-stack array ['198.51.100.2', '2001:db8::2']; supported by all except reject)
    # routing-mark: 2026                        # [optional] Override firewall mark SO_MARK on this outbound's sockets (1..=2147483647; supported by all except reject) [requires root / CAP_NET_ADMIN or CAP_NET_RAW]
    tfo: false                                  # Enable TCP Fast Open (true / false / auto) for direct TCP (default false)
    # happy-eyeballs:                           # [optional] Dual-stack concurrent dialing (enabled by default)
    #   enable: true                            # Enable Happy Eyeballs (default true; false dials serially)
    #   try-delay-ms: 250                       # Delay before trying the next candidate address concurrently, in ms (10..=5000, default 250)
    #   # ipver-prefer: ipv6                    # [optional] Try ipv4 or ipv6 first; follows dns.prefer when omitted
    #   interleave: 1                           # Number of same-family addresses interleaved in the first round (1..=8, default 1)
    #   max-concurrent-try: 4                   # Max concurrent connection attempts per dial (1..=16, default 4)
    # tcp-congestion:                           # [optional] Congestion control for direct TCP; only affects local -> target (uploads); omitted = system default; same fields as VLESS tcp-congestion
    #   algorithm: bbr                          # Algorithm: bbr (default) | brutal | system
    #   bbr-profile: aggressive                 # eBPF BBR profile: conservative | standard (default) | aggressive | insane
    #   warm-start: false                       # Direct reaches many targets; false keeps them out of the shared warm start history (default true)

  # - name: LAB                                 # [optional] Experimental direct outbound that changes the first packets to avoid DPI; all options are off by default
  #   type: direct-lab                          # Outbound type: direct-lab (also accepts the binding, happy-eyeballs and tcp-congestion fields of direct)
  #   tls-record-clienthello-split:             # Split the TLS ClientHello into several TLS records
  #     enable: true                            # Default false
  #     position: sni-mid                       # Where to split: a number of bytes, a name or a list (default sni-mid)
  #   tcp-split: true                           # Send the first message in several TCP segments (default false)
  #   tcp-oob: false                            # Insert one byte of TCP urgent data (default false)

  - name: REJECT                                # Outbound name
    type: reject                                # Outbound type: reject (drops the connection immediately; binding and dial parameters are not configurable)

  # - name: upstream-http                       # [optional] HTTP proxy outbound (supports common binding and chained-dial fields)
  #   type: http                                # Outbound type: http
  #   server: http.example.org                  # Upstream server domain or IP
  #   port: 8080                                # Upstream server port (1..=65535)
  #   # interface-name: eth0                    # [optional] Bind to a NIC when dialing this upstream directly [requires root / CAP_NET_RAW]
  #   # bind-address: ['198.51.100.2', '2001:db8::2'] # [optional] Bind to a source IP when dialing this upstream directly
  #   # routing-mark: 2026                      # [optional] Override SO_MARK when dialing this upstream directly [requires root / CAP_NET_ADMIN or CAP_NET_RAW]
  #   # dialer-proxy: DIRECT                    # [optional] Chained pre-dial node name or dialer group name (omit to dial the upstream directly from this host)
  #   # allowed-dialer-group: [pool]            # [optional] Allowlist of dialer groups the REST API /dialers may switch to dynamically ([] disables dynamic override)
  #   auth:                                     # [optional] Basic auth credentials (mutually exclusive with user reference)
  #     username: '<user>'                      # Basic username
  #     password: '<pass>'                      # Basic password
  #   # user: alice                             # [variant] Reference a global users credential (remove auth)

  # - name: upstream-https                      # [optional] HTTPS proxy outbound
  #   type: https                               # Outbound type: https
  #   server: https.example.org                 # Upstream server domain or IP
  #   port: 443                                 # Upstream server port
  #   # auth: { username: '<user>', password: '<pass>' } # [optional] Basic auth credentials (or use user: alice instead)
  #   tls:                                      # [optional] Client TLS parameters
  #     server-name: https.example.org          # TLS SNI verification hostname (defaults to server if omitted)
  #     ca-file: ./certs/ca.pem                 # Custom root certificate PEM path (built-in public roots used if omitted)

  # - name: upstream-socks                      # [optional] SOCKS5 proxy outbound (TCP and UDP)
  #   type: socks5                              # Outbound type: socks5
  #   server: socks.example.org                 # Upstream server domain or IP
  #   port: 1080                                # Upstream server port
  #   # auth: { username: '<user>', password: '<pass>' } # [optional] SOCKS5 username and password (or use user: alice instead)

  # - name: upstream-ss                         # [optional] Shadowsocks outbound
  #   type: ss                                  # Outbound type: ss
  #   server: ss.example.org                    # Upstream server domain or IP
  #   port: 8388                                # Upstream server port
  #   cipher: chacha20-ietf-poly1305            # Cipher: standard aes-128-gcm | aes-256-gcm | chacha20-ietf-poly1305; Calibox-specific none | plain | chacha8-lite | chacha8-ietf-poly1305 | chacha12-ietf-poly1305
  #   password: '<pass>'                        # Shared password (may be empty for none/plain; or use user: alice)
  #   allow-udp: true                           # Enable UDP forwarding (default true)
  #   udp-over-tcp: false                       # Wrap UDP in UoT: false (default; native ADTP datagrams on adtp-*) | true | 1 | 2 | { enabled: true, version: 2 }
  #   # udp-over-tcp-version: 2                 # [optional] Protocol version with udp-over-tcp: true: 1 | 2 (default 2)
  #   # tcp-congestion:                         # [optional] Outbound TCP congestion control (tcp / tcp-plug-obfs / ws-plug-v2ray including UoT, omitted = system default; same fields as direct.tcp-congestion, incompatible with tcp-plug-sip003 and adtp-*)
  #   #   algorithm: bbr                        # Congestion algorithm: bbr (default) | brutal | system
  #   # transport:                              # [optional] Unified client transport (defaults to type: tcp)
  #   #   type: tcp-plug-obfs                   # [variant] Built-in simple-obfs client obfuscation transport
  #   #   config: { mode: http, host: cover.example.org, uri: / } # simple-obfs client parameters (mode: http | tls)
  #   # transport:                              # [variant] Built-in v2ray-plugin WebSocket / WSS client transport
  #   #   type: ws-plug-v2ray                   # Transport type: ws-plug-v2ray
  #   #   config:                               # v2ray-plugin client parameters
  #   #     mode: websocket                     # Transport mode: websocket only (default websocket)
  #   #     host: ws.example.org                # HTTP Host and default TLS SNI
  #   #     path: /ws                           # WebSocket path (default /)
  #   #     tls: true                           # Enable WSS (default false)
  #   #     headers: {}                         # Map of extra custom HTTP request headers
  #   #     disable-cert-verify: false          # Skip server certificate verification (default false)
  #   #     mux: false                          # Enable plugin mux (built-in implementation supports only false, the default)
  #   # transport:                              # [variant] External standalone-process SIP003 client plugin transport (mutually exclusive with dialer-proxy, bind-address/interface-name and tcp-congestion)
  #   #   type: tcp-plug-sip003                 # Transport type: tcp-plug-sip003
  #   #   config: { plugin: /usr/local/bin/custom-sip003, opts: 'client;mode=custom' }
  #   # transport:                              # [variant] Carried over the ADTP client transport (mutually exclusive with dialer-proxy and tcp-congestion)
  #   #   type: adtp-udp                        # Transport type, one of: adtp-udp (standard UDP) | adtp-udp-obfs (UDP with every datagram scrambled by obfs-password, no privileges) | adtp-udp-quic (looks like QUIC, requires sni, psk and a cipher other than none) | adtp-ftcp (Fake-TCP, Linux and Windows, see ftcp-mode) [requires root / administrator or the capabilities listed at ftcp-mode]
  #   #   config:                               # ADTP client configuration
  #   #     cipher: none                        # Data-plane cipher: none (default) | auto | auto-fast | chacha20-poly1305 | aes-128-gcm | chacha8-poly1305 | chacha12-poly1305 | chacha8-lite
  #   #     # psk: '<64-hex or Base64>'       # [optional] 32-byte pre-shared key (required when cipher != none)
  #   #     # sni: www.example.com              # [adtp-udp-quic only, required] Server name in the ClientHello of the disguise
  #   #     # obfs-password: '<password>'     # [adtp-udp-obfs only, required] Scrambling password, 4-4096 bytes, the same on both ends
  #   #     # server-addr: '192.0.2.20:8443'    # [optional] Connect directly to this IP:port instead of node server and port
  #   #     # bind-addr: '0.0.0.0:0'            # [optional] Local bind address and source port
  #   #     # ftcp-mode: auto                   # [optional, adtp-ftcp only] auto (default, tries raw, driver, tun; Windows supports driver only) | raw [Linux 5.12+, CAP_NET_RAW + CAP_NET_ADMIN] | driver [Linux 5.10+ CAP_BPF + CAP_NET_ADMIN; Windows administrator + WinDivert or ftcp-win.sys] | tun [Linux IPv4 only, CAP_NET_ADMIN and /dev/net/tun] | a list such as [driver, raw], tried in order
  #   #     # driver-type: default              # [optional, only if ftcp-mode can choose driver] Driver: default (default; eBPF on Linux, WinDivert or ftcp-win.sys on Windows) | ebpf (Linux only)
  #   #     # driver-iface: eth0                # [optional, Linux only if ftcp-mode can choose driver] Physical NIC for the eBPF attach (auto-detected from routing if omitted) [requires root]
  #   #     # ebpf-object: built-in             # [optional, Linux only if ftcp-mode can choose driver] eBPF object: built-in (default, bundled adtp_mimic.o) or a custom .o path [requires root]
  #   #     # tun-name: adtp0                   # [optional, only if ftcp-mode can choose tun] ADTP-dedicated TUN device name (auto-generated if omitted) [requires root]
  #   #     # tun-ip: '100.127.250.1/30'        # [optional, only if ftcp-mode can choose tun] Dedicated TUN point-to-point CIDR (IP/xx, 0.0.0.0 not allowed: the address before the slash is assigned to the kernel TUN, the adjacent host IP is used by the userspace Fake-TCP stack; auto-allocated if omitted) [requires root]
  #   #     # tfo: false                          # [optional, adtp-ftcp only] TCP Fast Open (true / false / auto): handshake and first data in the SYN, needed on both ends (default false)
  #   #     send-earlydata: true                # Enable client 0-RTT first-packet send (default true, on adtp-udp-quic false)
  #   #     mode: fec                           # Transport mode: fec (default) | retransmit
  #   #     dial: 0                             # FEC utility dial (-100..=100, default 0; non-zero only allowed with mode: fec)
  #   #     startup: normal                     # Per-sender startup preset: conservative | normal (default) | aggressive | insane
  #   #     # startup-overrides:                # [optional] Per-sender startup overrides (requires auto/bbr3 and ml-startup: false; omitted fields keep startup preset, unknown keys error)
  #   #     #   # --- Common (5 fields, FEC & Retransmit) ---
  #   #     #   initial-cwnd-kib: 32            # Initial congestion window KiB (6..=1024)
  #   #     #   initial-pacing-mib-s: 80        # Initial pacing rate MiB/s (1..=1024)
  #   #     #   ack-growth-percent: 150         # Window growth per byte ACKed in percent (1..=800, 100 = 1.0x)
  #   #     #   warm-cap-kib: 1024              # Send-history warm-start window cap KiB (6..=32768, must be >= final initial cwnd)
  #   #     #   probe-limit-percent: 110        # Cold-start ACK-spacing rate cap percent (0..=400; 0 disables)
  #   #     #   # --- mode: fec only (8 fields) ---
  #   #     #   fec-warm-percent: 90            # Historical bandwidth initial validation ratio (1..=100; capped at 80% under shallow limiter; skips normal fec-full when set)
  #   #     #   fec-reopen-percent: 120         # Delivery-rate ratio threshold to reopen fast ACK growth (100..=400)
  #   #     #   fec-slow-percent: 65            # Slow-delivery threshold for early brake (1..=100)
  #   #     #   fec-slow-delay-us: 3000         # Queueing-delay delta threshold for early brake in us (1..=15000)
  #   #     #   fec-max-rounds: 12              # Max cold-start rounds (1..=64)
  #   #     #   fec-validation-rounds: 3        # Warm-start validation rounds (1..=8)
  #   #     #   fec-validation-growth-percent: 20 # Per-byte window growth during warm validation (0..=100)
  #   #     #   fec-validation-cap-percent: 120 # BDP window cap during warm validation (100..=200)
  #   #     #   # --- mode: retransmit only (9 fields) ---
  #   #     #   # retx-warm-percent: 80         # Local send-history rate scaling percent (1..=100)
  #   #     #   # retx-warm-bdp-percent: 90     # Local send-history BDP window percent (1..=200)
  #   #     #   # retx-warm-cap-mb-s: 100       # Local send-history rate cap MB/s (1..=1024)
  #   #     #   # retx-pacing-gain-percent: 250 # BBR3 STARTUP pacing gain percent (100..=800)
  #   #     #   # retx-cwnd-gain-percent: 220   # BBR3 STARTUP cwnd gain percent (100..=800)
  #   #     #   # retx-progress-percent: 115    # STARTUP bandwidth growth threshold percent (101..=200)
  #   #     #   # retx-stall-rounds: 4          # STARTUP low-growth exit rounds (1..=32)
  #   #     #   # retx-flight-limit-percent: 150 # STARTUP in-flight cap percent (0..=800; 0 adds no cap)
  #   #     #   # retx-early-brake: true        # Early queueing brake toggle (bool)
  #   #     # fec:                              # [optional] Fine-grained FEC configuration
  #   #     #   policy: auto                    # Redundancy policy: auto (default) | fixed | off
  #   #     #   max-window: 64                  # Max coding window in packets (1..=64, default 64)
  #   #     #   recovery: analytic              # Redundancy rule when policy: auto: analytic (default) | legacy | delay-model | online | neural
  #   #     #   overhead-price-milli: 250       # Price of redundancy in the cost model in thousandths (higher sends less redundancy, default 250)
  #   #     #   exogenous-delay-filter: true    # Exclude rate-independent exogenous jitter from queue delay estimates (default true)
  #   #     #   fixed-redundancy-bps: 2000      # Fixed redundancy in basis points (0..=10000, default 2000 = 20%)
  #   #     # congestion:                       # [variant] Pure-retransmit congestion control configuration (only allowed with mode: retransmit)
  #   #     #   algo: bbr3                      # Congestion algorithm: auto (default) | bbr3 | copa | brutal-guarded | brutal
  #   #     #   warm-start: true                # Enable local send-history warm start (default true)
  #   #     #   rx-warm-start: true             # Enable reverse receive-history warm-start hint (default true)
  #   #     #   ml-startup: false               # Enable ML dynamic startup tier selection (default false; disables startup-overrides)
  #   #     #   up-bps: 13107200                # brutal / brutal-guarded send rate (B/s, default 13107200)
  #   #     #   down-bps: 26214400              # brutal / brutal-guarded receive rate (B/s, default 26214400)
  #   #     #   guard-delay-ms: 45              # brutal-guarded latency guard in ms (1..=5000, default 45)
  #   #     max-rate-bps: 0                     # Ceiling of the local sending rate in bytes/s (0 = unlimited, or 16384..=400000000, default 0)
  #   #     mtu: { initial: 1380, max: 1460 }   # Initial MTU (default 1380) and max MTU (default 1460, range 1200..=9000)
  #   #     # perf: { profile: balanced, gf256-fec: auto, checksum: auto, conn-window: 4194304, stream-window: 1048576, fec-max-window: 32, replay-window-packets: 2048, slab-pool-bytes: 2097152 } # [optional] Per-node, per-field override of global perf
  #   #     max-streams: 256                    # Max concurrent streams per ADTP connection (>= 1, default 256)
  #   #     max-pool-connections: 1             # Concurrent connections in the client's underlying ADTP connection pool (>= 1, default 1)
  #   #     sockets: 1                          # Concurrent local carrier sockets per connection (1..=8, udp and ftcp, default 1)
  #   #     hop-interval-sec: 0                 # Port-hopping interval in seconds (0 off, or 5..=3600, default 0; udp and ftcp)
  #   #     # hop-ports: '8443,20000-20100'     # [optional] Destination port set (requires hop-interval-sec >= 5 or sockets > 1)
  #   #     max-datagram-size: 1200             # Max payload bytes per datagram (default 1200)
  #   #     keepalive-interval-sec: 15          # Keepalive interval in seconds (5..=120, default 15)
  #   #     idle-timeout-sec: 120               # Idle disconnect timeout in seconds (>= keepalive-interval-sec, default 120)
  #   #     handshake-timeout-ms: 5000          # Handshake timeout in ms (>= 100, default 5000)
  #   #     algo-switch-caps: 7                 # Bitmask of dynamic algorithm negotiation capabilities (default 7)
  #   #     path-cache-capacity: 256            # Path-parameter cache capacity keyed by server IP (0 disables, default 256)
  #   #     path-cache-ttl-secs: 1800           # Path cache expiry in seconds (default 1800)
  #   #     protocol-version: 2                 # ADTP protocol version proposed by the client (default 2)
  #   #     supported-versions: [2]             # List of ADTP protocol versions supported by the client (default [2])

  # - name: upstream-ss2022                     # [optional] Shadowsocks 2022 outbound
  #   type: ss2022                              # Outbound type: ss2022
  #   server: ss2022.example.org                # Upstream server domain or IP
  #   port: 8389                                # Upstream server port
  #   cipher: 2022-blake3-aes-256-gcm           # Cipher: standard 2022-blake3-aes-128-gcm | 2022-blake3-aes-256-gcm | 2022-blake3-chacha20-poly1305; Calibox-specific 2022-blake3-none | 2022-blake3-chacha8-lite | 2022-blake3-chacha8-poly1305 | 2022-blake3-chacha12-poly1305
  #   password: '<Base64 key>'                  # Single Base64 master key (or use user: alice)
  #   allow-udp: true                           # Enable UDP forwarding (default true)
  #   # udp-over-tcp / transport:               # [optional] UoT and unified transport (tcp | tcp-plug-obfs | ws-plug-v2ray | tcp-plug-sip003 | adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp; fields as in upstream-ss)

  # - name: upstream-hy2                        # [optional] Hysteria 2 outbound
  #   type: hy2                                 # Outbound type: hy2
  #   server: hy2.example.org                   # Upstream server domain or IP
  #   port: 443                                 # Upstream primary UDP port
  #   password: '<auth password>'               # Auth password (or use user: alice to reference a global user)
  #   tls:                                      # TLS settings (optional)
  #     server-name: hy2.example.org            # TLS SNI hostname (optional, defaults to server)
  #     # ca-file: ./certs/ca.pem               # [optional] Custom server root certificate PEM path (mutually exclusive with disable-cert-verify: true)
  #     # alpn: [h3]                            # [optional] Custom TLS ALPN list (default [h3])
  #     # client-cert-file: ./certs/client.pem  # [optional] mTLS client certificate file path (must pair with client-key-file, or use inline client-cert / client-key)
  #     # client-key-file: ./certs/client.key   # [optional] mTLS client private key file path
  #     # client-cert: ['<cert PEM line>']      # [variant] Inline mTLS client certificate PEM lines (mutually exclusive with client-cert-file)
  #     # client-key: ['<key PEM line>']        # [variant] Inline mTLS client private key PEM lines (mutually exclusive with client-key-file)
  #     # ech-config: '<Base64 ECHConfigList>'  # [optional] TLS Encrypted Client Hello config (Chrome Parrot is disabled automatically when enabled)
  #     # disable-cert-verify: false            # [optional] Skip server certificate verification (default false; true is mutually exclusive with ca)
  #     # pin-sha256: '<leaf cert SHA-256>'     # [optional] Additional check of the server leaf certificate DER SHA-256 hex fingerprint
  #   # security:                               # [optional] UDP obfuscation config (default { type: none })
  #   #   type: obfs                            # Enable Salamander obfuscation
  #   #   config:                               # Salamander parameters
  #   #     type: salamander                    # Obfuscation algorithm: salamander only
  #   #     password: '<obfs password>'     # Shared obfuscation password, 4..=4096 bytes
  #   #     max-packet-size: 1350               # Optional max outer UDP packet size (1208..=65507)
  #   allow-udp: true                           # Relay UDP over QUIC Datagram (default true)
  #   ext:                                      # [optional] Beyond the basic Hysteria 2 protocol
  #     send-earlydata: false                   # Enable QUIC 0-RTT (default false; Chrome Parrot is disabled automatically when enabled)
  #     # hop-ports: '443,20000-20010'          # [optional] Client port-hopping target port set
  #     # hop-interval: 30                      # [optional] Port-hop interval in seconds (>= 5, default 30, requires hop-ports)
  #   quic:                                     # QUIC congestion and window tuning (fields and ranges as for inbound local-hy2.quic)
  #     congestion: bbr                         # Congestion algorithm: bbr (default) | cubic | reno | brutal | force-brutal
  #     bbr-profile: aggressive                 # BBR profile: standard (default) | aggressive | conservative
  #     init-stream-receive-window: 1048576     # Initial per-stream receive window in bytes
  #     max-stream-receive-window: 1048576      # Max per-stream receive window in bytes
  #     init-connection-receive-window: 8388608 # Initial connection receive window in bytes
  #     max-connection-receive-window: 8388608  # Max connection receive window in bytes
  #     max-idle-timeout: 30                    # Idle timeout in seconds (30s advertised during handshake when Chrome Parrot is enabled)
  #     keep-alive-period: 10                   # Keepalive interval in seconds
  #     max-incoming-streams: 128               # Max concurrent incoming bidirectional streams
  #     disable-path-mtu-discovery: false       # Disable PMTU discovery (default false)
  #     disable-gso: false                      # Disable UDP GSO (default false)
  #     disable-chrome-parrot: false            # Disable Chrome QUIC handshake parameter emulation (client default false, i.e. emulation on)

  # - name: upstream-tuic                       # [optional] TUIC v5 (QUIC) outbound (supports common bind and dialer-proxy fields)
  #   type: tuic                                # Outbound type: tuic
  #   server: tuic.example.org                  # Upstream server domain or IP
  #   port: 443                                 # Upstream server UDP port (1..=65535)
  #   uuid: '<user UUID>'                       # User UUID (or use user: alice to reference a global user)
  #   password: '<password>'                    # User password (optional, defaults to empty string; mutually exclusive with user)
  #   allow-udp: true                           # Enable UDP forwarding (default true)
  #   udp-relay-mode: native                    # UDP relay mode: native (default, QUIC Datagram) | quic (one uni-stream per packet); conflicts with udp-over-stream: true
  #   # udp-over-stream: false                  # [variant] Relay UDP over a single bidirectional stream (UoT) (default false; omit udp-relay-mode when true)
  #   # udp-over-stream-version: 2              # [optional] Protocol version with udp-over-stream: true: 1 | 2 (default 2)
  #   congestion-control: cubic                 # QUIC congestion controller: cubic (default) | bbr | new_reno
  #   zero-rtt-handshake: false                 # Enable QUIC 0-RTT handshakes (default false)
  #   heartbeat: 10s                            # TUIC heartbeat interval (integer seconds or duration string, default 10s)
  #   idle-timeout: 30s                         # QUIC connection idle close timeout (default 30s)
  #   # keep-alive-period: 10s                  # [optional] QUIC transport keep-alive interval (0 or omitted disables)
  #   stream-receive-window: 8MiB               # Per-stream receive window (default 8MiB)
  #   connection-receive-window: 20MiB          # Connection receive window (default 20MiB)
  #   max-concurrent-streams: 1024              # Max concurrent streams the peer may open per connection (default 1024)
  #   # initial-packet-size: 1200               # [optional] Initial QUIC packet size (>= 1200)
  #   disable-path-mtu-discovery: false         # Disable path MTU discovery (default false)
  #   tls:                                      # TLS settings towards the server (optional)
  #     server-name: tuic.example.org           # TLS SNI hostname (defaults to server when omitted)
  #     alpn: [h3]                              # Custom ALPN list (must match the server; no ALPN sent when omitted)
  #     # ca-file: ./certs/ca.pem               # [optional] Custom root CA PEM path (or inline ca array)
  #     # client-cert-file: ./certs/client.pem  # [optional] mTLS client certificate file (or inline client-cert)
  #     # client-key-file: ./certs/client.key   # [optional] mTLS client private key file (or inline client-key)
  #     # ech-config: '<Base64 ECHConfigList>'  # [optional] Standard TLS ECH configuration
  #     # disable-cert-verify: false            # [optional] Skip server certificate verification (default false)
  #     # disable-sni: false                    # [optional] Do not send the TLS SNI extension (default false)
  #     # pin-sha256: '<leaf SHA-256 hex>'      # [optional] Also pin the leaf certificate SHA-256 fingerprint (string or list)

  # - name: upstream-anytls                     # [optional] AnyTLS (TCP/TLS multiplexing and length padding) outbound (supports common bind and dialer-proxy fields)
  #   type: anytls                              # Outbound type: anytls
  #   server: anytls.example.org                # Upstream server domain or IP
  #   port: 443                                 # Upstream server TCP port (1..=65535)
  #   password: '<password>'                    # Authentication password (or use user: alice to reference a global user)
  #   allow-udp: true                           # Enable UDP forwarding (default true)
  #   idle-session-check-interval: 30s          # Idle session check interval (integer seconds or duration string, default 30s)
  #   idle-session-timeout: 30s                 # Idle session close timeout (default 30s)
  #   min-idle-session: 0                       # Minimum idle sessions kept during checks (default 0)
  #   # client-metadata: 'calibox/0.1.0'        # [optional] Client metadata string reported in handshakes (default calibox/<version>)
  #   disable-reuse: false                      # Disable session reuse and open a new connection per request (default false)
  #   # happy-eyeballs:                         # [optional] Dual-stack concurrent dialing parameters (same fields as DIRECT.happy-eyeballs, enabled by default)
  #   #   enable: true
  #   # tcp-congestion:                         # [optional] Outbound TCP congestion control (same fields as DIRECT.tcp-congestion)
  #   #   algorithm: bbr
  #   tls:                                      # Client TLS parameters (optional; AnyTLS outbound always uses TLS)
  #     server-name: anytls.example.org         # TLS SNI hostname (defaults to server when omitted)
  #     # alpn: [h2, http/1.1]                  # [optional] Custom ALPN list (no ALPN sent when omitted)
  #     # ca-file: ./certs/ca.pem               # [optional] Custom root CA PEM path (or inline ca array)
  #     # client-cert-file: ./certs/client.pem  # [optional] mTLS client certificate file (or inline client-cert)
  #     # client-key-file: ./certs/client.key   # [optional] mTLS client private key file (or inline client-key)
  #     # ech-config: '<Base64 ECHConfigList>'  # [optional] Standard TLS ECH configuration
  #     # disable-cert-verify: false            # [optional] Skip server certificate verification (default false)
  #     # disable-sni: false                    # [optional] Do not send the TLS SNI extension (default false)
  #     # pin-sha256: '<leaf SHA-256 hex>'      # [optional] Also pin the leaf certificate SHA-256 fingerprint (string or list)

  # - name: upstream-tsubasa                    # [optional] Tsubasa v2 outbound (requires --features tsubasa build)
  #   type: tsubasa                             # Outbound type: tsubasa
  #   server: edge.example.org                  # Upstream server domain or IP
  #   port: 443                                 # Upstream server port
  #   password: '<shared password>'             # Shared password
  #   transport: auto                           # Transport: udp (default) | faketcp | auto (faketcp on Linux and Windows x86_64)
  #   look: quic                                # Mimicry mode: none (default) | quic | tls
  #   look-name: cover.example.org              # [optional] SNI sent in mimic handshakes (defaults to server)
  #   allow-udp: true                           # Whether to enable UDP (default true)

  # - name: upstream-wg                         # [optional] WireGuard outbound (runs in user space, no network interface)
  #   type: wireguard                           # Outbound type: wireguard
  #   server: wg.example.org                    # Upstream server domain or IP
  #   port: 51820                               # Upstream server port
  #   private-key: '<client private key>'       # Client private key (wg genkey)
  #   public-key: '<server public key>'         # Server public key
  #   preshared-key: '<Base64 key>'             # [optional] Preshared key (wg genpsk)
  #   addresses: [10.0.0.2/32]                  # Tunnel addresses (at most one IPv4 and one IPv6)
  #   dns: ['tls://1.1.1.1']                    # DNS to ask through the tunnel, written like dns.ns (optional, defaults to resolving with dns.proxy-ns)
  #   mtu: 1420                                 # Tunnel MTU (1280..=9000, default 1420)
  #   persistent-keepalive: 0                   # Keepalive interval (seconds, default 0, off)
  #   reserved: [0, 0, 0]                       # Reserved bytes of each message (default all 0, only if the provider asks for it)
  #   allow-udp: true                           # Whether to enable UDP (default true)

  # - name: upstream-lfp                        # [optional] LFP outbound (carries IP packets; websites measure the same TCP and TLS delay)
  #   type: lfp                                 # Outbound type: lfp
  #   server: lfp.example.org                   # Upstream server domain or IP
  #   port: 443                                 # Upstream server port
  #   uuid: '<user UUID>'                       # User UUID (or user: alice to refer to a global user)
  #   dns: ['tls://1.1.1.1']                    # DNS to ask through the tunnel, written like dns.ns (optional, defaults to resolving with dns.proxy-ns)
  #   allow-udp: true                           # Whether to enable UDP (default true)
  #   unsent-buffer: 48KiB                      # Most unsent data in the outer socket (default 48KiB, range 4KiB-4MiB)
  #   transport: { type: tls }                  # Transport, written as in the VLESS outbound (reality without flow and ext)

  # - name: tailnet                             # [optional] Tailscale outbound (runs in user space, no network interface)
  #   type: tailscale                           # Outbound type: tailscale
  #   auth-key: '<auth key>'                    # [optional] Key that adds this device; without it a login address is logged
  #   hostname: calibox                         # Name of this device (default calibox)
  #   control-url: https://hs.example.org       # Headscale server (default https://controlplane.tailscale.com)
  #   state-dir: tailscale/tailnet              # Folder for the keys of this device (default data-dir/tailscale/<name>)
  #   exit-node: home-server                    # Exit node: name, IP or auto:any (optional, default none)
  #   accept-routes: true                       # Whether to use the subnet routes of other devices (default true)
  #   ephemeral: false                          # Whether the server deletes this device once it is offline (default false)
  #   dns: ['tls://1.1.1.1']                    # DNS for domains outside the tailnet, written like dns.ns (optional)
  #   ca-file: ca.pem                           # [optional] Additional CA for a private Headscale server
  #   allow-udp: true                           # Whether to enable UDP (default true)

  # - name: upstream-vless                      # [optional] VLESS outbound
  #   type: vless                               # Outbound type: vless
  #   server: vless.example.org                 # Upstream server domain or IP
  #   port: 443                                 # Upstream server port
  #   uuid: '<user UUID>'                       # VLESS user UUID (or use user: alice to reference a global user)
  #   encryption: none                          # VLESS inner encryption: none (default) or mlkem768x25519plus.native.0rtt.<server public key...> post-quantum encryption
  #   xudp-reuse-mode: source                   # XUDP tunnel reuse policy: source (default, reuse per source) | multi-session (pooled multi-session Mux)
  #   # xudp-max-sessions: 16                   # [optional] Max concurrent UDP sessions per connection in multi-session mode (1..=65535, default 16)
  #   allow-udp: true                           # Relay UDP over XUDP (default true)
  #   transport:                                # Transport configuration (defaults to bare tcp if omitted)
  #     type: reality                           # Transport type: reality (ext.dirtls turns on DirTLS; remove ext for a standard Xray peer)
  #     config:                                 # REALITY + Vision client parameters
  #       tfo: false                            # Enable TCP Fast Open (true / false / auto) (default false)
  #       flow: xtls-rprx-vision-udp443         # Flow control: omitted (no Vision, never copied directly) | xtls-rprx-vision-udp443 (allows UDP/443) | xtls-rprx-vision (blocks UDP/443)
  #       server-name: cover.example.org        # Camouflage target SNI domain to borrow
  #       public-key: '<X25519 server public key>' # REALITY server X25519 public key (Base64URL)
  #       # mldsa65-verify: '<ML-DSA-65 public key>' # [optional] 1952-byte Base64URL post-quantum public key for verifying the server certificate signature
  #       short-id: '<short-id>'                # REALITY short-id (even-length hex, 0..=16 chars)
  #       x25519mlkem768: true                  # Offer X25519MLKEM768 hybrid post-quantum key exchange first in ClientHello (default true)
  #       # client-fingerprint: chrome          # [optional] Browser to emulate for the TLS fingerprint (currently only chrome, the default)
  #       # client-ver: '26.3.27'               # [optional] Client version written to the REALITY SessionId for server-side ver-limit checks
  #       ext:                                  # [optional] Not compatible with mainstream protocols (needs Vision)
  #         dirtls:
  #           enable: true                      # Whether to use DirTLS (default false)
  #           secret: '<DirTLS secret>'         # DirTLS secret (same on both ends, may stay while DirTLS is off)
  #           max-ech: 240                      # [optional] Largest ECH payload after splicing, in bytes (144..=16000, default 240)
  #           ech-overflow: reality-chrome      # [optional] What happens above it: reality-chrome (default) | ignore
  #         vision-seed:                        # [optional] Client-side Vision padding seed (fields and ranges as for inbound vision-seed)
  #           packets: 2                        # Number of initial packets to pad
  #           regular-min: 8                    # Min padding bytes for regular packets
  #           regular-max: 16                   # Max padding bytes for regular packets
  #           long-min: 16                      # Min padding bytes for long packets
  #           long-max: 32                      # Max padding bytes for long packets
  #           delay-min-ms: 0                   # Random delay lower bound in ms
  #           delay-max-ms: 1                   # Random delay upper bound in ms
  #           interval-ms: 1                    # Fragment interval in ms
  #           scheme: ['0=128-256', 'stop=2']   # Frame size and stop-packet scheme
  #       # tcp-congestion:                     # [optional] Outbound per-connection TCP congestion control (independent per side; omitted = bbr on dirtls, system default on plain reality)
  #       #   algorithm: bbr                    # Algorithm: bbr (default) | brutal | system
  #       #   prefer: ebpf                      # Backend preference: ebpf (default) | kernel (mutual fallback; keeps OS default if neither works)
  #       #   bbr-profile: standard             # eBPF BBR profile: conservative | standard (default) | aggressive | insane
  #       #   warm-start: true                  # Enable per-path send/receive history warm start (default true, eBPF only)
  #       #   ecn: auto                         # eBPF BBR response to ECN marks: auto (default, per profile) | off (ignore marks)
  #       #   # brutal-rate: 100 Mbps           # [required for algorithm: brutal] Target pacing rate (500 Kbps..=1 Tbps)
  #       #   # brutal-cwnd-gain: 2.0           # [optional for algorithm: brutal] cwnd gain (0.5..=8.0, default 2.0)
  #       #   # bbr-overrides:                  # [optional, algorithm: bbr + eBPF only] Per-connection overrides; omitted keeps profile default, explicit 0 applies; never mutates shared profile or follows later ctl.py set
  #       #   #   startup-pacing-gain: 3.0      # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   startup-cwnd-gain: 2.25       # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   drain-gain: 0.35              # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   cwnd-gain: 2.0                # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   probe-up-gain: 1.25           # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   probe-down-gain: 0.75         # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   full-bw-thresh: 1.25          # Multiplier (<= 16, rounded to 1/256, result must be > 0)
  #       #   #   extra-acked-gain: 1.0         # Multiplier (<= 16, rounded to 1/256, rounded 0 allowed)
  #       #   #   full-bw-cnt: 3                # Consecutive rounds without significant growth (1..=255)
  #       #   #   startup-loss-pct: 2           # Startup early-exit loss threshold percent (0..=100)
  #       #   #   loss-thresh-pct: 2            # Steady-state non-probe loss trigger percent (0..=100)
  #       #   #   min-rtt-win-ms: 10000         # Min-RTT filter window ms (1..=3600000)
  #       #   #   probe-rtt-ms: 200             # ProbeRTT duration ms (0..=60000)
  #       #   #   cwnd-min-target: 4            # Min congestion window packets (1..=65535)
  #       #   #   warm-cwnd-cap: 768            # Send-history warm-start cwnd cap packets (0..=4294967295; 0 removes profile cap)
  #       #   #   warm-rx-cwnd-cap: 32          # Receive-only warm-start cwnd cap packets (0..=4294967295; 0 disables expansion)
  #       #   #   warm-pacing-pct: 100          # Warm-start initial pacing percent (0..=1000)
  #       #   #   warm-bdp-pct: 100             # Warm-start initial BDP window percent (0..=1000)
  #       #   #   warm-rounds: 1                # Max warm-start rounds (0..=255)
  #       #   #   downgrade-pct: 75             # Delivery ratio percent triggering peak downgrade (0..=100)
  #       #   #   ecn-classic-cut-pct: 15       # Inflight cut per classic ECN event (0..=90; 0 disables)
  #       #   #   ecn-factor-pct: 33            # AccECN inflight cut factor (0..=100; 0 disables)
  #       #   #   ecn-thresh-pct: 50            # AccECN mark share that ends a probe (0..=100; 0 disables)
  #   # transport:                              # [variant] Bare TCP transport (same as omitting transport)
  #   #   type: tcp                             # Bare TCP
  #   # transport:                              # [variant] Plaintext WebSocket transport
  #   #   type: ws                              # WebSocket transport
  #   #   config:                               # WS client parameters
  #   #     path: /ws                           # Request path (default /)
  #   #     headers: { Host: ws.example.org }   # Custom handshake request headers
  #   #     max-early-data: 2048                # Optional 0-RTT Early Data byte limit (1..=65536)
  #   #     early-data-header-name: Sec-WebSocket-Protocol # Early Data header name
  #   # transport:                              # [variant] Standard client TLS transport
  #   #   type: tls                             # Standard TLS transport
  #   #   config:                               # Client TLS parameters
  #   #     server-name: vless.example.org      # SNI hostname (defaults to server if omitted)
  #   #     ca-file: ./certs/ca.pem             # Optional custom CA file path (or inline ca array; mutually exclusive with disable-cert-verify)
  #   #     # ca: ['<CA PEM line>']            # [variant] Inline root certificate PEM lines
  #   #     alpn: [h2, http/1.1]                # Optional ALPN list
  #   #     # ech-config: '<Base64 ECH>'        # [optional] Standard TLS ECHConfigList
  #   #     # client-cert-file: ./certs/client.pem # [optional] mTLS client certificate file (or inline client-cert)
  #   #     # client-key-file: ./certs/client.key  # [optional] mTLS client private key file (or inline client-key)
  #   #     # disable-cert-verify: false        # [optional] Skip certificate verification (default false)
  #   # transport:                              # [variant] WebSocket over TLS (WSS) transport
  #   #   type: wss                             # WSS transport
  #   #   config:                               # WSS client parameters
  #   #     path: /wss                          # WebSocket path
  #   #     headers: { Host: wss.example.org }  # Custom request headers
  #   #     max-early-data: 2048                # Optional Early Data byte limit (1..=65536)
  #   #     early-data-header-name: Sec-WebSocket-Protocol # Early Data header name
  #   #     tls:                                # Client TLS parameters (supports all fields of transport.type: tls above)
  #   #       server-name: wss.example.org      # SNI hostname
  #   #       ca-file: ./certs/ca.pem           # Optional custom CA file path
  #   # transport:                              # [variant] XHTTP transport (fields aligned with Xray xhttpSettings, kebab-case)
  #   #   type: xhttp                           # XHTTP transport
  #   #   config:                               # XHTTP client parameters (also supports server headers/x-padding-*/session-id-*/seq-*/uplink-*/sc-* fields, see /en/docs/protocols/dirtls)
  #   #     host: xhttp.example.org             # Request Host (defaults to tls.server-name or server if omitted)
  #   #     path: /xhttp                        # Path prefix (default /)
  #   #     mode: auto                          # auto (default, same as packet-up) | packet-up | stream-up | stream-one
  #   #     # x-padding-bytes: '100-1000'       # [optional] Padding length range
  #   #     # xmux:                             # [optional] Connection multiplexing policy (range fields accept int, 'from-to', or { from, to })
  #   #     #   max-concurrency: '16-32'        # Max concurrent requests per connection
  #   #     #   max-connections: 0              # Max underlying connections (0 derives from max-concurrency)
  #   #     #   c-max-reuse-times: 0            # Max reuse count per connection
  #   #     #   h-max-request-times: '600-900'  # Max requests per HTTP/2 connection
  #   #     #   h-max-reusable-secs: '1800-3000' # Max reusable duration per HTTP/2 connection (secs)
  #   #     #   h-keep-alive-period: 0          # H2 PING keepalive interval (secs; 0 uses Chrome default 45s, negative disables)
  #   #     # download-settings: { server: down.example.org, port: 443, config: { path: /xhttp, tls: { server-name: down.example.org } } } # [optional] Split upload/download paths
  #   #     tls:                                # [optional] Client TLS (plaintext HTTP/1.1 if omitted; HTTP/1.1 only when alpn is just http/1.1, otherwise HTTP/2)
  #   #       server-name: xhttp.example.org    # SNI hostname
  #   # transport:                              # [variant] VLESS over ADTP client transport (mutually exclusive with dialer-proxy)
  #   #   type: adtp-udp                        # Transport type: adtp-udp | adtp-udp-obfs | adtp-udp-quic | adtp-ftcp [requires root]
  #   #   config:                               # ADTP client parameters (full fields as for upstream-ss ADTP transport.config, incl. startup/startup-overrides/congestion)
  #   #     cipher: none                        # Data-plane cipher (default none)
  #   #     mode: fec                           # Transport mode: fec (default) | retransmit
  #   #     startup: normal                     # Per-sender startup preset: conservative | normal (default) | aggressive | insane
  #   #     # startup-overrides: {}             # [optional] Per-sender startup overrides (all 22 fields documented on upstream-ss)
  #   #     # congestion:                       # [variant, mode: retransmit only] Congestion & warm-start parameters (same as upstream-ss)
  #   #     #   algo: auto                      # auto (default) | bbr3 | copa | brutal-guarded | brutal
  #   #     #   warm-start: true                # Local send-history warm start (default true)
  #   #     #   rx-warm-start: true             # Reverse receive-history warm-start hint (default true)
  #   #     #   ml-startup: false               # ML dynamic startup tier selection (default false; disables startup-overrides)

dns:                                            # Built-in Fake-IP DNS service and upstream resolvers
  listen: '127.0.0.1:11053'                     # DNS TCP/UDP listen address (default 127.0.0.1:1053) [ports < 1024 require root / CAP_NET_BIND_SERVICE]
  enable: true                                  # Start the built-in DNS listener and Fake-IP allocation (default true; false means no port is bound and the system resolver is used)
  ipv6: true                                    # Answer AAAA queries and resolve IPv6 upstreams (default true; false ignores ipv6-range and prefer)
  mode: fake-ip                                 # DNS mode: fake-ip (default) | redir-host (clients get real IPs)
  prefer: default                               # Address ordering preference for directly resolved domains: default (default) | ipv4 | ipv6
  hijack-dns: true                              # Transparently hijack TCP/UDP port 53 traffic to any destination IP on the inbound forwarding path and hand it to the built-in DNS (default true)
  # interface-name: eth0                        # [optional] Bind all upstream DNS query sockets to a physical NIC [requires root / CAP_NET_RAW]
  # fake-ip-filter: ['localhost', '*.home.arpa', '+.lan', 'GEOSITE,private'] # [optional] Domain patterns exempt from Fake-IP that return real IPs (* matches one label, +. matches the apex and all subdomains), or domain rules without a target
  # base-ns:                                    # [optional] Bootstrap DNS for resolving domain-form upstream DNS servers (IP, local or system only; defaults to such entries of ns)
  #   - '223.5.5.5'                             # UDP bootstrap DNS IP (default port 53)
  # ns:                                         # [optional] Upstream DNS for direct and fake-ip-filter domains (supports local/system, IP[:port], udp://, tcp://, tls://, https://, http://, quic://, ts://<Tailscale outbound>, lab://; TLS types accept ?sni=&ca-file=&disable-cert-verify=)
  #   - local                                   # Use the system resolver (A/AAAA only)
  # dns-route: follow-route                     # [optional] Outbound that carries ns queries: follow-route (default, same as route for the domain) | list of domain rules with a target
  # proxy-ns:                                   # [optional] Upstream DNS list for when the proxy control plane or rules need remote / pollution-resistant resolution (defaults to ns)
  #   - 'tls://dns.alidns.com:853'              # DoT upstream example (a domain name is resolved with base-ns)
  # update-ns:                                  # [optional] Dedicated upstream DNS list for online updates (config.updates; defaults to ns)
  #   - 'https://dns.alidns.com/dns-query'      # DoH upstream example
  # proxy-relookup: false                       # [optional] For connections to a real IP, send proxies the domain to look up again instead of the IP (default false)
  # ns-concurrency-policy: race                 # [optional] How each ns list is queried: race (default, all at once, first valid answer wins) | fallback (in order)
  # ns-fallback-timeout: 2000                   # [optional] How long fallback waits before the next server (ms, 100..=5000, default 2000)
  # dns-filter:                                 # [optional] An answer with an address matching any rule is invalid (route rules without a target)
  #   - 'AND,((DOMAIN-SUFFIX,example.com),(DST-GEOIP,CN))'
  #   - 'DST-IP-CIDR,0.0.0.0/8,REFUSED'             # Optional response code at the end, default NXDOMAIN
  fake-ip:                                      # Fake-IP address pool configuration
    ipv4-range: [198.18.0.0/15]                 # IPv4 Fake-IP range list (default [198.18.0.0/15], must not overlap)
    ipv6-range: ['2001:2::/64']                 # IPv6 Fake-IP range list (default ['2001:2::/64'], IPv4-mapped ranges not allowed)
    mode: random                                # Allocation order: random (default, random sampling) | sequential (incrementing)
  cache:                                        # Fake-IP lease cache and persistence configuration
    algorithm: reject                           # Pool-full eviction policy: reject (default, refuse new allocations) | fifo | lru | lfu
    ttl: 60                                     # TTL in seconds of DNS answers returned to clients (> 0, default 60)
    retention: 86400                            # Retention in seconds of domain-to-Fake-IP mappings (>= ttl, default 86400)
    auto-sliding: true                          # Slide retention forward on reverse-lookup hits (default true)
    capacity: 65536                             # Max active domain leases (> 0, default 65536)
    # database: ./fake-ip.sqlite                # [optional] SQLite persistence file path for Fake-IP leases (resolved relative to the config file; in-memory only if omitted)
  # lab:                                        # [optional] How queries to lab:// servers in ns are written (experimental)
  #   strategy: split-labels-pointer            # Default split-labels-pointer; see the dns page for all strategies
  hosts:                                        # Static Hosts mapping configuration
    enable: false                               # Enable Hosts resolution (default false; when on, entries are checked first, then system hosts)
    use-system: false                           # Load system /etc/hosts (default false)
    use-config: true                            # Enable custom static entries below (default true)
    entries:                                    # Custom domain to single-IP or multi-IP list mapping (must not fall inside the active fake-ip ranges)
      demo.test: [127.0.0.1, '::1']             # Example: one domain mapped to a dual-stack IP list
      single.test: 127.0.0.1                    # Example: one domain mapped to a single IP

# sniffer:                                      # [optional] Traffic protocol sniffing and domain recovery
#   enable: false                               # Enable traffic sniffing (default false)
#   parse-pure-ip: true                         # Sniff pure-IP connections that have no domain metadata (default true)
#   force-dns-mapping: true                     # Sniff Fake-IP-mapped connections for calibration (default true)
#   override-dest: true                         # Override the connection destination hostname with the sniffed domain by default (default true)
#   timeout: 100                                # First-packet sniff timeout in ms (1..=10000, default 100)
#   sniff:                                      # Enabled protocols and port ranges (when omitted and enable: true, the three common ones below are enabled by default)
#     http:                                     # HTTP plaintext Host sniffing
#       ports: [80, '8080-8880']                # Sniffed ports and inclusive ranges
#       override-dest: false                    # Optional per-protocol override of the destination-override switch
#     tls:                                      # TLS ClientHello SNI sniffing
#       ports: [443, 8443]                      # Sniffed ports
#       override-dest: true                     # Override the connection destination with the SNI
#     quic:                                     # QUIC Initial packet SNI sniffing
#       ports: [443, 8443]                      # Sniffed UDP ports
#       override-dest: true                     # Override the connection destination with the QUIC SNI
#   force-domain: ['+.v2ex.com']                # Domain patterns to re-sniff even when a domain is already known
#   skip-domain: ['*.push.apple.com']           # Domain patterns that skip destination override when matched
#   skip-src-address: [192.168.0.3/32]          # Client source IP/CIDR list excluded from sniffing
#   skip-dst-address: [192.168.0.4/32]          # Destination IP/CIDR list excluded from sniffing

# mitm:                                         # [optional] Local HTTPS MITM decryption and HTTP(S) rewrite engine (off by default, zero overhead)
#   enable: false                               # Enable MITM decryption and rewriting (default false)
#   persist: true                               # Save hosts and rules added through the API to mitm.db (default true)
#   # ca-cert: ./mitm-ca.crt                    # [optional] Custom root certificate path (must pair with ca-key; mitm-ca.crt/key are auto-generated in data-dir if omitted)
#   # ca-key: ./mitm-ca.key                     # [optional] Custom root certificate private key path
#   # cert-db: ./mitm-certs.db                  # [optional] Database path for the generated CA and its private key (default <data-dir>/cert.db)
#   hosts: ['api.example.com', '*.debug.example.org'] # Hostnames to decrypt via TLS MITM (exact names, *.subdomain, *suffix, *, IP)
#   excluded-hosts: ['pin.debug.example.org']   # Hosts exempt from MITM decryption (takes precedence over hosts)
#   disable-cert-verify: false                  # Skip certificate verification when MITM connects to the upstream origin (default false)
#   max-body-size: 4194304                      # Max buffered bytes for rewriting a single request/response body (1..=67108864, default 4 MiB; larger bodies are streamed through)
#   # rewrites:                                 # [optional] Structured rewrite rule list (may be combined with rewrite-rules)
#   #   - name: add-debug-header                # Optional rule name
#   #     kind: request-header                  # Rewrite kind: url | request-header | response-header | request-body | response-body
#   #     pattern: '^https?://api\.example\.com/' # Regex matching the URL
#   #     action: replace                       # Action: url supports 302/307/reject/reject-200/reject-img/reject-dict/reject-array; header supports add/replace/del; body supports replace
#   #     target: 'X-Debug'                     # Target request/response header name, redirect target URL, or body search regex (optional depending on kind/action)
#   #     value: 'Calibox'                      # New field value or replacement text to write (optional depending on kind/action)
#   rewrite-rules:                              # Single-line rewrite rules compatible with Surge / Loon / Quantumult X
#     - '^https?://ads\.example\.com/.* - reject-dict' # Example: URL block returning empty JSON
#     - '^https?://old\.example\.com/(.*) https://new.example.com/$1 302' # Example: URL 302 redirect
#     - 'http-request ^https?://api\.example\.com/ header-add X-Debug Calibox' # Example: request header injection
#     - 'http-response ^https?://api\.example\.com/ "vip":false "vip":true' # Example: response body replacement
#   # module-files: ['./modules/adblock.sgmodule'] # [optional] List of external .sgmodule / .conf module file paths to load

# capture:                                      # [optional] Records all connections (can also be toggled live via PATCH /capture/status)
#   enable: false                               # Enable message capture by default (default false)
#   persist: true                               # Save records to capture.db (default true)
#   max-entries: 2000                            # Max sessions kept in memory / capture store (1..=10000, default 2000)
#   max-body-size: 65536                        # Truncation limit in bytes per recorded request or response body (0..=4194304, default 64 KiB)
#   max-connection-size: 1048576                # Bytes of content saved per connection (0 saves none, default 1 MiB)
#   max-size: 536870912                         # Bytes on disk for all content (default 512 MiB)

groups:                                         # Policy group list (nested references allowed; circular dependencies forbidden)
  - name: default                               # Group name (referenced by route rules or other groups)
    type: select                                # Group type: select | url-test | fallback | load-balance | dialer
    switch-behavior: reset-conn                 # Existing connection handling on switch: reset-conn (default, close old) | keep-conn (keep old) | trans-conn (attempt smooth transfer)
    # hide-and-seek: false                      # [optional] Hide in dashboards (default false for non-dialer groups; adds hidden: true in /proxies)
    # icon: 'https://example.org/icon.png'      # [optional] Icon URL shown in dashboards (non-dialer groups only)
    proxies: [DIRECT, REJECT]                   # Candidate outbounds or sub-groups (non-empty)
  # - name: auto                                # [optional] Automatic latency-based selection group
  #   type: url-test
  #   url: https://www.gstatic.com/generate_204 # Probe URL (default https://www.gstatic.com/generate_204)
  #   interval: 300                             # Probe interval in seconds or duration string such as 5m (default 300)
  #   timeout: 5000                             # Probe timeout in ms (1..=60000, default 5000)
  #   tolerance: 50                             # Switching tolerance in ms (default 0)
  #   lazy-tester: true                         # Only probe while traffic hits this group (default false)
  #   expected-status: 204                      # Accepted HTTP status code or range (e.g. 200-299/302)
  #   max-failed-times: 5                       # Consecutive dial failures before marking dead (default 5)
  #   proxies: [DIRECT]
  # - name: fb                                  # [optional] Failover group (uses the first alive member in order)
  #   type: fallback
  #   url: https://www.gstatic.com/generate_204
  #   interval: 300
  #   proxies: [DIRECT]
  # - name: lb                                  # [optional] Load-balancing group
  #   type: load-balance
  #   strategy: round-robin                     # round-robin | consistent-hashing | sticky-sessions (default round-robin)
  #   # hash-key: in-user                       # Optional: in-user (consistent-hashing or sticky-sessions only)
  #   url: https://www.gstatic.com/generate_204
  #   interval: 300
  #   proxies: [DIRECT]
  # - name: pool                                # [optional] Pre-dial dialer group (for outbound dialer-proxy and switching chains via the /dialers API)
  #   type: dialer                              # Group type: dialer (name must not be GLOBAL)
  #   hide-and-seek: true                       # Hide from the regular /proxies panel (default true for dialer; false makes it public and persisted in select.db)
  #   switch-behavior: reset-conn               # Existing connection handling on dialer switch: reset-conn (default) | keep-conn | trans-conn
  #   proxies: [upstream-socks, DIRECT]         # Candidate pre-dial outbound nodes

# qos:                                          # [optional] Weighted bandwidth sharing and rate limits per route rule (off by default; no data path overhead while off)
#   enable: true                                # Main switch (default false)
#   up: 50Mbps                                  # Total upload bandwidth: auto (default, detected) or a rate such as 50Mbps / 6MiB
#   down: auto                                  # Total download bandwidth, same format as up
#   default-weight: 100                         # Weight of rules without p and of other traffic (1..=10000, default 100)
#                                               # Rule syntax: 'DOMAIN,api.example.org,default,p100:l100MiB2' (weight 100, limit 100 MiB/s, 2 second bucket)

route:                                          # Route rule list (first match from top to bottom wins; at least one entry)
  # - 'SLOT,default'                            # [optional] Explicit anchor for inserting dynamic route rules (route.db) (default slot default is first, bottom is before the last MATCH; custom names match ^[A-Za-z0-9_.-]{1,64}$)
  # - 'LUA,route.lua,default'                   # [optional] Select route via <data-dir>/route.lua (script returns a function like function(f) return f.network == 'tcp' end; no process info needed)
  # - 'LUA,route.lua,uid,default'               # [variant] Lua route selection with local connection f.uid injected
  # - 'LUA,route.lua,process,default'           # [variant] Lua route selection with f.uid, f.process_name and f.process_path injected [cross-UID under hidepid requires root]
  - 'AND,((DOMAIN,localhost),(NETWORK,TCP)),default' # Example compound AND rule: TCP traffic to localhost goes to the default group
  - 'DST-IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'     # Loopback IPv4 range goes direct (no-resolve skips proactive DNS resolution for domain targets)
  # - 'DOMAIN,api.example.org,default'          # [optional] Exact domain match
  # - 'DOMAIN-SUFFIX,example.org,default'       # [optional] Domain suffix match (covers the apex and all subdomains)
  # - 'DOMAIN-KEYWORD,tracker,REJECT'           # [optional] Domain keyword substring match
  # - 'DOMAIN-REGEX,^cdn[0-9]+\.example\.net$,default' # [optional] Case-insensitive domain regex match (single quotes recommended to keep backslashes)
  # - 'DOMAIN-WILDCARD,*.cdn-?.example.org,default' # [optional] Domain wildcard match (* any text, ? one character)
  # - 'DST-IP-CIDR6,2001:db8::/32,default,no-resolve' # [optional] Destination IPv6 CIDR match
  # - 'SRC-IP-CIDR,192.0.2.0/24,default'        # [optional] Client source IPv4 CIDR match
  # - 'SRC-IP-CIDR6,fd00::/8,default'           # [optional] Client source IPv6 CIDR match
  # - 'IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,default' # [optional] Match on the last bits of the destination IP
  # - 'SRC-IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,default' # [optional] Match on the last bits of the client source IP
  # - 'IP-VERSION,v6,default,no-resolve'        # [optional] Destination IP version match: v4 | v6
  # - 'IP-ASN,13335/15169,default,no-resolve'   # [optional] Autonomous system match (needs ASN.mmdb in data-dir)
  # - 'SRC-IP-ASN,13335,default'                # [optional] Autonomous system match of the client source IP (needs ASN.mmdb in data-dir)
  # - 'UID,1000/2000-2005,default'              # [optional] Local socket owner UID match (single values, inclusive ranges and /-separated lists)
  # - 'GID,1000/2000-2005,default'              # [optional] Group match of the local process [cross-UID under hidepid requires root]
  # - 'PROCESS-NAME,curl,default'               # [optional] Exact local process name match [cross-UID under hidepid requires root]
  # - 'PROCESS-PATH,/usr/bin/firefox,default'   # [optional] Local process executable absolute path match [cross-UID under hidepid requires root]
  # - 'PROCESS-NAME-REGEX,^(firefox|chromium)$,default' # [optional] Local process name regex match [cross-UID under hidepid requires root]
  # - 'PROCESS-PATH-REGEX,^/opt/tools/.*$,default' # [optional] Local process path regex match [cross-UID under hidepid requires root]
  # - 'IN-NAME,local-http/local-socks,default'  # [optional] Inbound name match (/-separated list of inbound names)
  # - 'IN-PORT,1080/2000-2010,default'          # [optional] Inbound port match
  # - 'IN-INTERFACE,br-lan/eth0,default'        # [optional] Match on the network interface on which the connection arrived
  # - 'DSCP,46/8-10,default'                    # [optional] DSCP match (0-63)
  # - 'FWMARK,0x10/100-110,default'             # [optional] Firewall mark match [the mark of local sockets requires CAP_NET_ADMIN]
  # - 'PROTOCOL,ssh/stun,default'               # [optional] Sniffed protocol match: tls | http | quic | ssh | dns | stun | dtls | bittorrent | rdp | smb | mqtt | postgres | wireguard | ntp (needs sniffer.enable)
  # - 'IN-USER,alice/bob,default'               # [optional] Inbound authenticated username match (global users[].name or inline username)
  # - 'IN-USER-ID,7/beta,default'               # [optional] Inbound global user users[].id match
  # - 'NETWORK,UDP,default'                     # [optional] Transport protocol match: TCP | UDP | ICMP
  # - 'SRC-PORT,50000-51000,default'            # [optional] Client source port match (single values, inclusive ranges and / lists)
  # - 'DST-PORT,80/443/8000-8100,default'       # [optional] Destination port match
  # - 'OR,((DOMAIN,one.test),(DOMAIN,two.test)),default' # [optional] Compound OR rule (matches if any sub-condition holds)
  # - 'NOT,((NETWORK,TCP)),default'             # [optional] Logical NOT rule (exactly one sub-condition allowed)
  # - 'DST-GEOIP,LAN,DIRECT,no-resolve'             # [optional] Destination IP geo / private-network group match (LAN built in; country codes need GeoIP.dat or MMDB; prefix ! negates)
  # - 'SRC-GEOIP,LAN,default'                   # [optional] Client source IP geo / private-network group match
  # - 'GEOSITE,category-games@cn,default'       # [optional] GeoSite domain set match (needs GeoSite.dat; supports @attr and @!excluded-attr; prefix ! negates the whole)
  # - 'RULE-SET,lists/media.yaml,default,no-resolve' # [optional] External rule-set file match (relative to data-dir; file may be payload: [...], a YAML array or plain-text lines; nested RULE-SET not allowed)
  # - 'SUB-RULE,(IN-USER,alice),rules/alice.yaml' # [optional] If the condition matches, check the complete rules in a file (relative to data-dir); continues below if none matches
  - 'MATCH,default'                             # Catch-all rule (place last; if omitted and nothing matches, the connection is rejected)

# proxy:                                        # [optional] Platform transparent interception and desktop system proxy integration
#   tun:                                        # [optional] Virtual NIC TUN transparent interception config
#     inbound: local-socks                      # Inbound name used for accounting and rule IN-NAME attribution (must reference an existing inbound in inbounds)
#     device: calibox0                          # TUN device name to create or reuse on Linux (1..=15 chars) [creating/configuring the device requires root / CAP_NET_ADMIN; not needed when using file-descriptor]
#     # file-descriptor: 3                      # [variant] Inherit an externally pre-opened non-blocking TUN file descriptor (no root needed; cannot be combined with auto-route / auto-redirect)
#     stack: mixed                              # Protocol stack: smoltcp (default) | mixed (kernel TCP + userspace UDP) | system (full kernel TCP stack)
#     mtu: 1420                                 # TUN interface MTU (default 1500; minimum 576 for IPv4 only, 1280 when IPv6 is included)
#     addresses: [172.19.0.1/30, 'fdfe:dcba:9876::1/126'] # TUN interface CIDR address list (non-loopback addresses required for mixed/system or when auto-route is on) [writing the device address without file-descriptor requires root / CAP_NET_ADMIN]
#     forward-icmp: blackhole                   # Ping handling: blackhole (default, drop) | local (the core answers) | route (the rules choose an outbound)
#     max-tcp-sessions: 8192                    # Max concurrent TUN TCP sessions (default 8192, 0 = unlimited)
#     max-udp-sessions: 2048                    # Max concurrent TUN UDP sessions (default 2048, 0 = unlimited)
#     fullcone: false                           # Enable Fullcone endpoint-independent NAT for UDP sessions to direct-connect IP targets over TUN (default false)
#     auto-route: true                          # Take over policy routing and systemd-resolved DNS via Netlink (default false) [requires root / CAP_NET_ADMIN]
#     auto-redirect: false                      # Enable kernel-level TCP redirect, UDP/ICMP mark steering & DNS DNAT via Netlink nf_tables (default false) [requires root / CAP_NET_ADMIN]
#     strict-route: false                       # Enable strict anti-leak routing (blocks traffic of unconfigured address families; requires auto-route; default false) [requires root / CAP_NET_ADMIN]
#     auto-route-lan: false                     # Also route the local LAN subnet into the TUN (default false; before enabling, exclude the physical gateway via route-exclude-address or exclude-interface; requires auto-route/auto-redirect) [requires root / CAP_NET_ADMIN]
#     routing-mark: 2026                        # Anti-loop SO_MARK injected into all outbound sockets when auto-route is on (1..=2147483647) [requires root / CAP_NET_ADMIN or CAP_NET_RAW]
#     auto-redirect-input-mark: 0x2023          # Firewall mark stamped by auto-redirect UDP/ICMP chains to steer into TUN (default 0x2023, 1..=2147483647, != routing-mark) [requires root / CAP_NET_ADMIN]
#     route-exclude-address: [172.31.0.0/16, 'fd31::/64'] # Destination CIDR list exempt from auto-route/redirect (requires auto-route or auto-redirect) [requires root / CAP_NET_ADMIN]
#     exclude-interface: []                     # Ingress NIC list exempt from policy routing and redirect (e.g. ['ap0']; requires auto-route/auto-redirect) [requires root / CAP_NET_ADMIN]
#     include-interface: []                     # Bridge interfaces accepted by auto-redirect prerouting when allow-lan is off (e.g. ['docker0', 'virbr0']; requires auto-redirect) [requires root / CAP_NET_ADMIN]
#     exclude-uid: []                           # Local UID list exempt from policy routing and redirect (e.g. [1000]; requires auto-route/auto-redirect) [requires root / CAP_NET_ADMIN]
#     exclude-uid-range: []                     # Inclusive UID range list exempt from policy routing and redirect (format '1000-1010' or '1000:1010'; requires auto-route/auto-redirect) [requires root / CAP_NET_ADMIN]
#   system-proxy:                               # [optional] Automatic desktop (GNOME gsettings) system proxy setup
#     inbound: local-mixed                      # Referenced local proxy inbound name (only http, socks5 or mixed inbounds)
```
