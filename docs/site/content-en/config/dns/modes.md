---
title: DNS process
sidebar_position: 7.01
description: What happens from a DNS query to the connection, and which DNS servers are asked.
---

# DNS process

[`dns.mode`](/docs/config/dns/) decides which address an app gets when it looks up a domain. The core then has to know which domain a connection belongs to, so that domain rules in [`route`](/docs/config/route/) work.

| | `fake-ip` | `redir-host` |
| --- | --- | --- |
| The app gets | A placeholder address | The real address |
| Query to `ns` before the app connects | No | Yes |
| The proxy receives | The domain | The real address, or the domain with [`proxy-relookup`](/docs/config/dns/#proxy-relookup) |
| IP rules in `route` | The core looks up the domain first | Use the address the app got |
| Domains that share an address | Always told apart | The last one looked up counts |

## `fake-ip`

![How fake-ip works](/diagrams/en/dns-fake-ip.svg)

- A `dns-filter` rule that needs no IP, such as `DOMAIN-SUFFIX,ads.example`, blocks the domain before it gets a Fake-IP. Rules that depend on the IP are skipped at this point.
- The answer comes from the [`fake-ip`](/docs/config/dns/) pools at once, without waiting for `ns`.
- Domains in `hosts` or `fake-ip-filter` get real addresses. The core remembers their domain, so `route` uses both the domain and the IP. A proxy receives the IP, unless [`proxy-relookup`](/docs/config/dns/#proxy-relookup) is `true`: then it receives the domain and looks it up again. Domains in `hosts` are still sent as the IP.
- If `dns-route` selects `REJECT` for a domain in `fake-ip-filter`, `ns` is not asked and the app gets `NXDOMAIN`.
- An answer rejected by `dns-filter` is dropped. With [`ns-concurrency-policy`](/docs/config/dns/) `race`, the core waits for a valid answer from the other servers; with `fallback`, it asks the next server. If all answers are rejected, the app gets `NXDOMAIN`, or the response code set in the [`dns-filter`](/docs/config/dns/) rule. Addresses from `hosts` are not checked.
- In step 2, the core asks `ns` directly, unless a rule in your own `dns-route` list matches the domain.
- If no server gives a valid answer in step 2, a `DIRECT` connection is closed. For an IP rule in `route`, the connection stays open: matching continues without an IP, so `DST-GEOIP,CN` does not match and `NOT,((DST-GEOIP,CN))` does.
- An IP rule such as `DST-GEOIP,CN` makes the core look up the domain first. That IP is only used for matching: a proxy still receives the domain. Add `no-resolve` to the rule to skip it instead.

<!-- quote: dns-filter-fake-ip -->

## `redir-host`

![How redir-host works](/diagrams/en/dns-redir-host.svg)

- With the default `dns-route: follow-route`, a domain is looked up through the outbound that will carry its traffic. Only the domain is known at this point, so rules that also depend on the IP, port or process are skipped.
- A proxy receives the real IP. With [`proxy-relookup`](/docs/config/dns/#proxy-relookup) set to `true`, it receives the domain and looks it up again.
- Answers rejected by `dns-filter` are handled as in `fake-ip` mode.
- If the app uses an address the core has not seen, for example one from its own DNS, `route` only sees the IP.

In both modes, the [sniffer](/docs/config/sniffer/) can read the domain from the connection itself. With `enable-override-destination`, that domain also replaces the address as the destination.

## `ns`, `base-ns`, `proxy-ns` and `update-ns`

| List | Looks up | If empty |
| --- | --- | --- |
| [`ns`](/docs/config/dns/) | Domains that apps visit, when the core needs the real IP | The system resolver |
| `proxy-ns` | The `server` hostname of outbounds, so that the core can connect to them | `ns` |
| `update-ns` | The hosts in [`config.updates`](/docs/config/config/) | `ns` |
| `base-ns` | The hostnames of other DNS servers, such as `dns.google` in `https://dns.google/dns-query` | The entries of `ns` that need no lookup: IPs, `local` and `system`. If there are none, the system resolver |

- With `fake-ip`, most domains that go through a proxy never reach `ns`. With `redir-host`, all domains do.
- Only queries to `ns` can go through a proxy, as [`dns-route`](/docs/config/dns/#dns-route) decides. `proxy-ns` and `update-ns` are always asked directly, also when `ns` stands in for them.
- [`ns-concurrency-policy`](/docs/config/dns/#ns-concurrency-policy) and `dns-filter` apply to all four lists. If a list has several servers, the hostname of each is looked up separately.
- `local` and `system` ask the operating system, so they have no server to find.
- [`ts://`](/docs/config/dns/#ts) only works in `ns`. If `ns` stands in for another list, its `ts://` entries are left out.
