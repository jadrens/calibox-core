---
title: route
sidebar_position: 9
---

# route

```yaml typical
route:
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'     # Local network without a proxy
  - 'DOMAIN-KEYWORD,tracker,REJECT'       # Block
  - 'DOMAIN-SUFFIX,example.org,default'   # Use the group default
  - 'GEOSITE,cn,DIRECT'                   # Domains in China without a proxy. Needs geosite.dat
  - 'DST-GEOIP,CN,DIRECT'                 # IPs in China without a proxy. Needs geoip.dat
  - 'MATCH,default'                       # Everything else. Keep it last
```

```yaml full
route:
  - 'SLOT,default'                                           # Rules added at runtime are inserted here
  - 'NETWORK,UDP,default'                                    # TCP | UDP | ICMP
  - 'DST-PORT,80/443/8000-8100,default'                      # Ports and ranges, separated by /
  - 'SRC-PORT,50000-51000,default'                           # Port of the client. Turns the decision cache off
  - 'IN-PORT,1080/2000-2010,default'                         # Port of the inbound
  - 'IN-NAME,local-http/local-socks,default'                 # Name of the inbound
  - 'IN-USER,alice/bob,default'                              # Name of the authenticated user
  - 'IN-USER-ID,7/beta,default'                              # users[].id of the authenticated user
  - 'IN-MARK,work/games,default'                            # Value of the header X-Calibox-Mark for the HTTP proxy
  - 'IN-INTERFACE,br-lan/eth0,default'                       # Interface the connection arrived on
  - 'DSCP,46/8-10,default'                                   # 0-63, first packet
  - 'DOMAIN,api.example.org,default,p100:u20MiB:d100MiB2'           # Exact domain. The end is optional: weight and rate limit
  - 'DOMAIN-SUFFIX,example.org,default'                      # The domain and its subdomains
  - 'DOMAIN-KEYWORD,tracker,REJECT'                          # Text anywhere in the domain
  - 'DOMAIN-WILDCARD,*.cdn-?.example.org,default'            # * is any text, ? is one character
  - 'DOMAIN-REGEX,^cdn[0-9]+\.example\.org$,default'         # Regular expression, ignores case
  - 'GEOSITE,category-games@cn,DIRECT'                       # List in geosite.dat. @cn: only entries with this attribute
  - 'SRC-IP-CIDR,192.0.2.0/24,default'                       # Source IPv4 range
  - 'SRC-IP-CIDR6,2001:db8:1::/48,default'                   # Source IPv6 range
  - 'SRC-IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,default'         # Last bits of the source IP
  - 'SRC-IP-ASN,64496,default'                               # Network of the source IP. Needs ASN.mmdb
  - 'SRC-GEOIP,LAN,default'                                  # Country or group of the source IP
  - 'DST-IP-CIDR,127.0.0.0/8,DIRECT,no-resolve'              # no-resolve: do not look up a domain for this rule
  - 'DST-IP-CIDR6,2001:db8::/32,default,no-resolve'          # Destination IPv6 range
  - 'IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,default,no-resolve'  # Last bits of the destination IP
  - 'IP-VERSION,v6,default,no-resolve'                       # v4 | v6
  - 'IP-ASN,64496/64500,default,no-resolve'                  # Network of the destination IP. Needs ASN.mmdb
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'                        # LAN or a country such as CN. ! negates
  - 'UID,1000/2000-2005,default'                             # User of the local program
  - 'FWMARK,0x10/100-110,default'                            # Firewall mark, decimal or hex
  - 'GID,1000/2000-2005,default'                             # Group of the local program
  - 'PROCESS-NAME,curl,default'                              # Program name, or package name on Android
  - 'PROCESS-NAME-REGEX,^(curl|wget)$,default'               # Regular expression, ignores case
  - 'PROCESS-PATH,/usr/bin/firefox,default'                  # Full path of the program
  - 'PROCESS-PATH-REGEX,^/opt/tools/.*$,default'             # Regular expression, ignores case
  - 'GEOAPP,telegram@android,default'                      # App in geoapp.dat, by program name or package
  - 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'              # All conditions match
  - 'OR,((DOMAIN,one.test),(DOMAIN,two.test)),default'       # At least one condition matches
  - 'NOT,((NETWORK,TCP)),default'                            # The condition does not match
  - 'RULE-SET,lists/media.yaml,default,no-resolve'           # File with conditions, all for this target
  - 'SUB-RULE,(IN-USER,alice),rules/alice.yaml'              # File with complete rules, used if the condition matches
  - 'PROTOCOL,ssh/stun,DIRECT'                               # tls | http | quic | bittorrent and others. Needs sniffer
  - 'LUA,choose.lua,process,default'                         # Script. uid or process adds fields, optional
  - 'MATCH,default'                                          # Everything else. Put it last
```

A list of routing rules, checked from top to bottom. The first match decides the outbound, and traffic that matches no rule is rejected. The list is required and must not be empty. The example shows every rule type once; a real list needs only a few of them.

`RULE-SET` and `SUB-RULE` files and scripts are read at startup. GeoIP, GeoSite and ASN data is loaded when a connection first needs it, unless [`perf.route`](/docs/config/perf/#perf-route) says otherwise.

## Rule Syntax

The format is `TYPE,PAYLOAD,TARGET[,options]`. `MATCH` has no payload. Sub-rules of logical rules and rules in `RULE-SET` files have no `TARGET`.

| Type | Example | Notes |
| --- | --- | --- |
| `DOMAIN` | `DOMAIN,api.example.org,proxy` | Exact match, case-insensitive |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,example.org,proxy` | The domain and its subdomains |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,tracker,REJECT` | Substring match |
| `DOMAIN-REGEX` | `DOMAIN-REGEX,^cdn[0-9]+\.example\.org$,proxy` | Rust `regex`, without lookaround or backreferences |
| `DOMAIN-WILDCARD` | `DOMAIN-WILDCARD,*.cdn-?.example.org,proxy` | `*` is any text, including dots and nothing; `?` is one character |
| `DST-IP-CIDR` / `DST-IP-CIDR6` | `DST-IP-CIDR,198.51.100.0/24,DIRECT,no-resolve` | Destination CIDR; accepts `,no-resolve` |
| `SRC-IP-CIDR` / `SRC-IP-CIDR6` | `SRC-IP-CIDR,203.0.113.0/24,DIRECT` | Source CIDR |
| `IP-SUFFIX` / `SRC-IP-SUFFIX` | `IP-SUFFIX,::aaaa:bbbb:cccc:dddd/64,proxy` | The last bits of the IP, e.g. a device whose IPv6 prefix changes; accepts `,no-resolve` |
| `IP-VERSION` | `IP-VERSION,v6,proxy,no-resolve` | `v4` or `v6` destination |
| `IP-ASN` / `SRC-IP-ASN` | `IP-ASN,13335/15169,proxy,no-resolve` | Autonomous system; needs an [ASN database](#asn-database) |
| `DST-GEOIP` | `DST-GEOIP,CN,DIRECT,no-resolve` | `geoip.dat` or MMDB; `LAN` is built in; `!` negates |
| `SRC-GEOIP` | `SRC-GEOIP,LAN,DIRECT` | GeoIP group of the source IP |
| `GEOSITE` | `GEOSITE,category-games@cn,proxy` | `geosite.dat`; supports `@attr`, `@!attr` and `!` |
| `DST-PORT` / `SRC-PORT` | `DST-PORT,80/443/8000-8100,proxy` | Ports and ranges, separated by `/` |
| `IN-PORT` | `IN-PORT,1080/2000-2010,proxy` | Port of the inbound. An inbound can listen on [several ports](/docs/config/inbounds/#several-ports) |
| `IN-INTERFACE` | `IN-INTERFACE,br-lan/eth0,proxy` | Network interface on which the connection arrived. See [Connection origin](#connection-origin) |
| `DSCP` | `DSCP,46/8-10,proxy` | DSCP of the first packet, `0–63` |
| `FWMARK` | `FWMARK,0x10/100-110,proxy` | Firewall mark, decimal or `0x` hex |
| `PROTOCOL` | `PROTOCOL,ssh/stun,DIRECT` | One or more of [14 names](#protocol-detection), such as `tls`, `quic` or `bittorrent` |
| `NETWORK` | `NETWORK,UDP,proxy` | `TCP` / `UDP` / `ICMP` |
| `IN-NAME` | `IN-NAME,local-http/local-socks,proxy` | List of inbound names |
| `IN-USER` / `IN-USER-ID` | `IN-USER,alice/bob,vip` | Authenticated username / global `users[].id` |
| `IN-MARK` | `IN-MARK,work/games,proxy` | Mark that a program wrote in its request to the HTTP proxy. See [Request marks](#request-marks) |
| `UID` | `UID,1000/2000-2005,proxy` | Socket UID |
| `GID` | `GID,1000/2000-2005,proxy` | Group of the local process |
| `PROCESS-NAME` / `PROCESS-PATH` | `PROCESS-NAME,curl,proxy` | Process name (package name on Android) / path |
| `PROCESS-NAME-REGEX` / `PROCESS-PATH-REGEX` | `PROCESS-NAME-REGEX,^(curl\|wget)$,proxy` | Case-insensitive regex |
| `GEOAPP` | `GEOAPP,telegram,proxy` | App or category in `geoapp.dat`; supports `@attr`, `@!attr` and `!`. See [App Database](#app-database) |
| `AND` / `OR` | `AND,((NETWORK,TCP),(DST-PORT,443)),proxy` | Can be nested up to depth `63` |
| `NOT` | `NOT,((NETWORK,TCP)),proxy` | Accepts one sub-condition |
| `RULE-SET` | `RULE-SET,lists/media.yaml,proxy,no-resolve` | Relative to `data-dir`; cannot be nested |
| `SUB-RULE` | `SUB-RULE,(IN-USER,alice),rules/alice.yaml` | If the condition matches, checks the rules of a file. See [Sub-rules](#sub-rules) |
| `LUA` | `LUA,choose.lua[,uid\|process],TARGET` | Sandboxed LuaJIT script |
| `SLOT` | `SLOT,default` | Position for dynamic rules from `route.db` (`^[A-Za-z0-9_.-]{1,64}$`) |
| `MATCH` | `MATCH,DIRECT` | Matches everything; top level only |

If the destination is a domain, also one restored from a Fake-IP, rules for the destination IP such as `DST-GEOIP` and `DST-IP-CIDR` look it up first, at most once per connection. A rule does not match if the lookup fails, or if it has `no-resolve` and the real IP is not known yet.

`DST-GEOIP` and `SRC-GEOIP` look for the group in `geoip.dat` in `data-dir`. If it is not there, they use the first of these files that exists: `Country.mmdb`, `GeoLite2-Country.mmdb`, `GeoIP2-Country.mmdb`, `geoip.mmdb`.

On Android, `PROCESS-PATH` and `PROCESS-PATH-REGEX` are accepted but never match.

Any top-level rule can carry a bandwidth weight and a rate limit after `TARGET`, e.g. `DOMAIN,api.example.org,proxy,p100:u20MiB:d100MiB2`. See [qos](/docs/config/qos/).

## When Rules Are Checked

Rules are checked once per connection, not for every packet. All later packets use the same outbound.

![How a TCP connection and a UDP session start and end](/diagrams/en/route-sessions.svg)

| | TCP connection | UDP session |
| --- | --- | --- |
| Identified by | `Source IP` `Source port` `Destination IP` `Destination port` | `Source IP` `Source port` `Destination IP` `Destination port` |
| Starts with | `SYN` | The first packet with a new combination of these |
| Ends with | `FIN` from both sides, or `RST` | No packets in either direction for [`udp-session-idle-secs`](/docs/config/perf/#udp-session-idle-secs) |

An app that sends UDP to three servers from one port has three sessions. Each is checked on its own and can use a different outbound. With `DIRECT`, they normally still share one outgoing port (FullCone NAT).

With [`forward-icmp: route`](/docs/config/tun/#forward-icmp), the rules are checked for each ping. Pings have no port and no process, so rules for these do not match.

If the chosen outbound [cannot carry](/docs/config/outbounds/#traffic-levels) the traffic, the connection fails with a message in the log. No other outbound is used instead. A configuration is refused if a rule only matches one `NETWORK` and leads directly to a node that cannot carry it.

### Reused UDP ports

UDP has no signal for the start or the end of a session. Two cases can therefore not be told apart:

- An app closes a port, and another app uses the same port for the same destination before the session has expired. Its packets join the old session and keep its outbound.
- Two sockets share a port with `SO_REUSEPORT` and send to the same destination. They are one session. On Linux, the process is unknown if several sockets fit, so `PROCESS-*`, `UID` and `GID` rules do not match.

Different destinations are never mixed up. In `hy2`, the client also sends a session ID, so two apps with the same port stay separate.

### What never reaches `route`

- Traffic that bypasses TUN, such as `route-exclude-address`, `linux.exclude-uid` and, by default, the local network.
- DNS queries that the core answers itself, see [`hijack-dns`](/docs/config/dns/). Its own queries to `ns` follow [`dns-route`](/docs/config/dns/#dns-route).
- Connections of the core itself, such as those to proxy servers.

If a rule is changed through the API, open connections keep their outbound. If another outbound is selected in a group, [`switch-behavior`](/docs/config/group/) decides what happens to them.

## Order and Speed

The first matching rule decides. Information is only looked up when a connection reaches a rule that needs it, so put rules without a lookup first:

| Rules | Lookup | What happens |
| --- | --- | --- |
| Domains, ports, inbounds, `RULE-SET` with domains, destination IPs with `no-resolve` | `none` | Only compares what is already known |
| Domains, if the sniffer finds them and [`override-dest`](/docs/config/sniffer/) is `false` | `sniff` | Reads the first data, unless it was already read |
| `UID`, `FWMARK` | `find-socket` | Finds the local socket |
| `GID` | `find-socket`, and without eBPF also `find-process` | Finds the socket, then its process if needed |
| `PROCESS-*` | `find-socket`, `find-process` | Finds the socket, then its process |
| `GEOSITE` | `none`, after `load-geosite` | The first connection loads the data |
| `DST-GEOIP`, `SRC-GEOIP` | `none`, after `load-geoip` | The first connection loads the data |
| `IP-ASN`, `SRC-IP-ASN` | `none`, after `load-asndata` | The first connection loads the data |
| `PROTOCOL`, if the client speaks first, as in all [supported protocols](#protocol-detection) | `sniff`, `find-protocol` | Reads the first data, which the client sends anyway |
| `PROTOCOL`, if the [server speaks first](#who-speaks-first) | `sniff`, `find-protocol`, on [usual ports](/docs/config/perf/#perf-route) `find-server-first-protocol` | Waits for data that the client does not send, then does not match |
| `LUA` | As `PROTOCOL`. With `uid` also `find-socket`, with `process` also `find-process` | Runs the script |
| Destination IPs without `no-resolve` | DNS | Looks up the IP, if the destination is a domain |

`none` means that nothing is looked up. `sniff` means that the [sniffer](/docs/config/sniffer/#how-protocols-are-recognized) reads the first data of the client, which needs `sniffer.enable`. The other names are options in [`perf.route`](/docs/config/perf/#perf-route), which can change when each lookup is made.

Whether a `PROTOCOL` rule waits depends on the connection, not on the protocols in the rule: `PROTOCOL,tls` also waits on an SMTP connection, because calibox cannot know that the client stays silent. With `find-server-first-protocol: off`, there is no wait on the ports where the server usually speaks first, and `PROTOCOL` rules do not match there. An exception is a rule whose protocols do not exist over TCP, such as `PROTOCOL,quic`: a TCP connection skips it without reading anything.

Within a logical rule the order does not matter: `AND,((PROCESS-NAME,curl),(DST-PORT,443))` looks up the process only for port 443. Many `DOMAIN`, `DOMAIN-SUFFIX` or `PROCESS-*` rules are about as fast as one.

### Socket and process lookup

On Linux, both lookups are faster with eBPF. On Windows, one search gives the process directly:

| | Linux without eBPF | Linux with eBPF | Windows |
| --- | --- | --- | --- |
| `find-socket` | Asks the kernel over netlink. Gives the UID and the mark | Reads what the eBPF program recorded when the socket was opened. Gives the UID, the GID and the mark | Searches the connection table of the system. Gives the process ID |
| `find-process` | Searches `/proc` for the process that has the socket open. Gives the name, the path and the GID | The process is already in the record. Its name and path are read from `/proc` once, then remembered | Gets the name and the path from the process ID |
| Time for both | About `10`–`16` ms | About `2`–`4` µs | About `0.1` ms, with `1000` TCP connections about `1` ms |

calibox loads the eBPF program by itself when a lookup is needed. The slower way is used if:

- the kernel or the permissions do not allow it, see [the requirements](/docs/config/perf/#ebpf-process-lookup);
- the socket was opened before the program was loaded;
- calibox runs in a container with its own PID namespace.

Android asks the system instead and does not use eBPF. Sockets on Windows have no UID, GID or mark, so `UID`, `GID` and `FWMARK` rules never match there, and finding processes of other users needs administrator rights. On macOS, `libproc` resolves `UID`, `GID`, `PROCESS-NAME` and `PROCESS-PATH` (own processes without root, all processes as `root`); sockets have no firewall mark, so `FWMARK` rules never match there.

### Caching

- `RULE-SET` and `SUB-RULE` files and `LUA` scripts are read and compiled once at startup. Rules that use the same file share it.
- Decisions are cached if [`route-cache-size`](/docs/config/perf/#profiles) is not `0`, including those made by a `RULE-SET` or in a `SUB-RULE` file. A cached decision checks no rules. DNS results are not part of this cache.
- Decisions after a `LUA` script was called are not cached, since the script can decide differently each time. Rules before it are cached as usual, so put `LUA` rules last.
- A `SRC-PORT` rule turns the cache off for all connections, since almost every connection has a different port.

## Sub-rules

```yaml
route:
  - 'SUB-RULE,(IN-USER,alice),rules/alice.yaml'
  - 'SUB-RULE,(AND,((NETWORK,UDP),(IN-PORT,1081))),rules/games'
  - 'MATCH,default'
```

```yaml
# <data-dir>/rules/alice.yaml
payload:
  - 'DOMAIN-SUFFIX,example.org,proxy'
  - 'DST-GEOIP,CN,DIRECT'
```

The file is found and written like a `RULE-SET` file, but its rules are complete: each has a target. If none of them matches, matching continues after the `SUB-RULE`. End the file with `MATCH` to prevent that.

A file can contain further `SUB-RULE` rules, but not `SLOT`.

## Connection Origin

`IN-INTERFACE` is available on Linux, Android and Windows; `DSCP` and `FWMARK` are available on Linux and Android. An unknown value matches no rule. On Windows, normal inbounds match the adapter alias (such as `Ethernet` or `WLAN`) that owns the connection's local address.

| Inbound | `IN-INTERFACE` | `DSCP` | `FWMARK` |
| --- | --- | --- | --- |
| `http`, `https`, `socks5`, `mixed`, and TCP of `ss` and `vless` | Yes | Yes | See below |
| `tproxy` | Yes | Yes | UDP: yes, Linux 5.19 or later. TCP: see below |
| TUN | The TUN device, or the real interface with `linux.auto-redirect` | Yes | See below |
| `wireguard` | No | Yes, of the packet in the tunnel | No |
| `hy2`, UDP of `ss`, ADTP transports | No | No | No |

- For TCP, the kernel only passes on the mark of a packet if `sysctl net.ipv4.tcp_fwmark_accept=1` is set.
- For a program on the same machine, `FWMARK` also matches the `SO_MARK` of its socket. This needs `CAP_NET_ADMIN`.
- `GID`, and `FWMARK` of local sockets, need a lookup of the local socket, like `UID` and `PROCESS-*`. [`perf.route`](/docs/config/perf/#perf-route) controls it.

## Protocol Detection

`PROTOCOL` needs [`sniffer.enable`](/docs/config/sniffer/). Without it, the rule never matches.

- The first data of a connection is checked when it reaches such a rule or a `LUA` rule, on all ports. Only the protocols that your rules name are checked. [`perf.route.find-protocol`](/docs/config/perf/#perf-route) can change when. `sniffer.sniff` only limits where domains are read. `skip-src-address` and `skip-dst-address` still apply.
- Over TCP: `tls`, `ssh`, `http`, `rdp`, `smb`, `mqtt` and `postgres`. Over UDP: `quic`, `dtls`, `wireguard` and `ntp`. Over both: `bittorrent`, `stun` and `dns`. See [how they are recognized](/docs/config/sniffer/#how-protocols-are-recognized). Protocols in which the server speaks first, such as FTP and SMTP, are not recognized.
- DNS queries that the core answers itself (`dns.hijack-dns`) never reach `route`.

### Who speaks first

calibox can only read what the client sends before the server is connected. If the client waits for the server, there is nothing to read. In all protocols that `PROTOCOL` supports, the client does not wait:

| First to speak | Protocols | At a `PROTOCOL` or `LUA` rule |
| --- | --- | --- |
| Client | `tls`, `http`, `bittorrent`, `rdp`, `smb`, `mqtt`, `postgres`, `quic`, `stun`, `dtls`, `wireguard`, `dns`, `ntp` | Recognized without a wait |
| Both | `ssh` | Recognized without a wait. The server sends its version first in many cases, but usual clients send theirs without waiting for it |

If the server speaks first, no protocol is recognized. The connection waits about `10` ms on the [ports where this is usual](/docs/config/perf/#perf-route), and `sniffer.timeout` (`100` ms by default) on any other port. To avoid the wait, decide these connections with an earlier rule, such as `DST-PORT,21/25/3306,DIRECT`.

## Request Marks

A program can add the header `X-Calibox-Mark` to its requests to the HTTP proxy, and `IN-MARK` rules choose the outbound by it. This way, connections of the same program can use different outbounds:

```bash
curl -x http://127.0.0.1:17890 --proxy-header 'X-Calibox-Mark: work' https://example.org
```

```yaml
route:
  - 'IN-MARK,work,office'
```

- It works for HTTP proxy requests, including `CONNECT`, to `http`, `https` and `mixed` inbounds. SOCKS5 has no headers, so it has no marks.
- A mark is a name. It is case-sensitive, has at most `128` bytes, and cannot contain `/` or `,`. The reply to an invalid or repeated mark is `400`.
- The core removes the header, so the destination does not see it.
- Plain HTTP needs the header in each request. For `https://` sites, the headers of the request are encrypted, so the mark belongs in the `CONNECT` request, as with `--proxy-header` of curl.
- Every program that can use the inbound can write any mark. Do not use it to restrict access; use `IN-USER` for that.

## ASN Database

`IP-ASN` reads `ASN.mmdb`, `GeoLite2-ASN.mmdb` or `GeoIP2-ASN.mmdb` from `data-dir`. The formats of MaxMind and IPinfo are supported. The file is only needed if there is such a rule; if it is missing then, the core downloads `ASN.mmdb`. The source and scheduled updates are set in [`config.updates.asn`](/docs/config/config/#config-updates). [`perf.route.load-asndata`](/docs/config/perf/#perf-route) sets when it is loaded.

## App Database

```yaml
route:
  - 'GEOAPP,telegram,proxy'               # One app, on all systems
  - 'GEOAPP,category-games,DIRECT'        # A category
  - 'GEOAPP,!category-browser,DIRECT'     # Programs other than browsers
```

`GEOAPP` reads `geoapp.dat` from `data-dir`. If it is missing, the core downloads it. The apps and their names are in [jadrens/geoapp](https://github.com/jadrens/geoapp). The source and scheduled updates are set in [`config.updates.geoapp`](/docs/config/config/#config-updates).

The database knows apps only by their names. One match is enough:

| Name | System |
| --- | --- |
| Program name, without regard to case and `.exe` | Windows, Linux, macOS |
| App name such as `Telegram.app`, also for the helper programs in the app | macOS |
| Package name, also for the other processes of the app | Android |

- Renamed programs are not found.
- If the program of a connection cannot be found, the rule does not match, not even with `!`.

## LUA Script

```yaml
route:
  - 'LUA,choose.lua,process,DIRECT'
```

```lua
-- data/choose.lua
return function(f)
  if f.host == 'api.example.org' then return 'DIRECT' end
  if f.process_name == 'curl' and f.network == 'tcp' then return true end
  return nil
end
```

Script paths are relative to `data-dir` and cannot point outside it. The input table `f` contains `host`, `ip`, `port`, `source_ip`, `source_port`, `inbound`, `user`, `user_id` and `network`. The fields `uid`, `gid`, `process_name`, `process_path`, `in_port`, `in_interface`, `in_mark`, `dscp`, `fwmark` and `protocol` are `nil` if unknown.

Scripts run in a sandbox, implemented in `crates/route/src/lua.rs`:

- `io`/`os`/`require` are removed, and JIT compilation is turned off with `jit.off()`.
- A script can execute at most 200,000 instructions. The count is checked every 1000 instructions.
- A script can use at most 8 MiB of memory.
