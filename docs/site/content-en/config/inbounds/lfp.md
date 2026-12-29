---
title: LFP inbound
sidebar_label: LFP
sidebar_position: 14.085
description: LFP server that forwards IP packets with the kernel.
tag: inbounds
---

# LFP inbound

```yaml typical
inbounds:
  - name: local-lfp
    type: lfp
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-names: [cover.example.org]
        target: 'cover.example.org:443'       # The website that other visitors see
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
```

```yaml full
inbounds:
  - name: local-lfp                             # Unique name. Required
    type: lfp                                   # Required
    listen: '0.0.0.0:443'                       # IP:port or a list. Required
    # interface-name: eth0                      # Bind to one interface. Default: not bound
    users:                                      # At least one
      - uuid: '<UUID>'                          # Must be unique
      # - user: alice                           # Or refer to the top-level users
    # pool: [10.213.0.0/16]                     # Private addresses for the tunnels. Default: [10.213.0.0/16]
    # allow-private: false                      # Let clients reach the server's private networks. Default: false
    # unsent-buffer: 48KiB                      # Unsent data in the socket, 4KiB-4MiB. Default: 48KiB

    transport:                                  # As in the VLESS inbound. Required
      type: reality
      config:
        server-names: [cover.example.org]
        target: 'cover.example.org:443'
        private-key: '<X25519 private key>'
        short-ids: ['<short id>']
        # fallbacks:                            # With them, a wrong uuid also falls back. Default: []
        #   - dest: '127.0.0.1:8443'
```

An LFP server. The kernel forwards IP packets that go out directly. LFP does not end these TCP connections itself, so websites measure the same delay with TCP and with TLS. See [LFP](/docs/protocols/lfp/) for how it works.

It needs Linux 5.2 or later, `/dev/net/tun` and `CAP_NET_ADMIN`. When it starts, it creates the interface `lfp0`, adds the nftables table `calibox_lfp0` and turns on IP forwarding. All of this is undone when it stops.

> Note: If the firewall of the system does not allow forwarding, for example with Docker or `ufw`, let `lfp0` through: `iptables -I FORWARD -i lfp0 -j ACCEPT` and `iptables -I FORWARD -o lfp0 -j ACCEPT`.

**`name`**: `string`

Name of the inbound. Required and unique.

**`type`**: `string`

Must be `lfp`. Required.

**`listen`**: `string or list of strings`

Listen address as `IP:port`. Required. It can have [several ports](/docs/config/inbounds/#several-ports).

**`interface-name`**: `string`

Interface that the listening socket is bound to, `1–15` bytes. Optional. It does not change which interface packets are forwarded to.

**`users`**: `list of objects`

The users. Required, not empty. Each has a `uuid`, or a `user` that refers to the top-level [`users`](/docs/config/users/) and takes the `uuid` from there. Several devices can use the same UUID at the same time.

**`transport`**: `object`

The transport and its settings. Required. It can be `reality`, `tls`, `ws`, `wss`, `xhttp`, `tcp` or any `adtp-*`, written as in the [VLESS inbound](/docs/config/inbounds/vless/#transport).

- `reality` cannot have `flow` and `ext`, which are only for VLESS; `adtp-udp-quic` and `adtp-ftcp-tls` support `transport.config.http-target`.
- LFP does not encrypt by itself. Use `tcp` and `ws` only in trusted networks or behind a reverse proxy that encrypts.

**`pool`**: `list of strings`

Private networks for the tunnels. Defaults to `[10.213.0.0/16]`. Takes one IPv4 network and at most one IPv6 network. They must not overlap with networks that the server is directly connected to, or the inbound does not start. The prefix length must be at least `8`.

For IPv6, add an IPv6 network, for example `[10.213.0.0/16, 'fd00:10::/64']`. The server needs IPv6 access itself. This also turns on IPv6 forwarding, and changes `accept_ra` from `1` to `2` so that the server does not lose its own IPv6 address.

**`allow-private`**: `boolean`

Whether clients can reach the private networks of the server. Defaults to `false`. Clients can never reach the server itself, other clients and `169.254.0.0/16`.

**`unsent-buffer`**: `string` or `integer`

The most unsent data that the outer TCP socket holds. It affects downloads. Defaults to `48KiB`. The valid range is `4KiB–4MiB`. A number without a unit means bytes.

On a busy line, a smaller value means a shorter delay for new connections. If it is too small, a fast line may not reach its full speed; try `128KiB` or more there. The same option of the [client](/docs/config/outbounds/lfp/) decides about the other direction. It only works on Linux and Android, and not for transports over UDP.

## Where traffic goes

[`route`](/docs/config/route/) chooses an outbound with the first packet of each connection:

| Chosen outbound | What happens |
| --- | --- |
| `DIRECT`, and `direct` without an interface, source address, `routing-mark` or `tcp-congestion` | The kernel forwards the packets unchanged and the connection is not ended |
| `wireguard` and `lfp` | TCP packets go straight into that tunnel. Only addresses and ports change, and the connection is not ended. UDP and pings are handled as in the next row |
| Any other | The packets are first turned into TCP connections and UDP sessions, which then use the outbound as with a [TUN](/docs/config/tun/). Websites no longer measure the same delay with TCP and with TLS |

The last row always applies if [`qos`](/docs/config/qos/) applies to the connection, or if a chosen `load-balance` group uses `round-robin` or `sticky-sessions`. It also applies to users with a `traffic-limit`.

The first packet has a destination IP but no domain. With the [`sniffer`](/docs/config/sniffer/), TCP and UDP that has to be sniffed is handled as in the last row, so domain and protocol rules match:

- `override-dest: true` (default): all connections to the sniffed ports.
- `override-dest: false`: only connections for which a rule needs the domain or the protocol. Put IP and port rules first to leave more connections to the kernel.

Without it, domain rules match only if the server's own `dns` has looked up the domain. The rules also choose an outbound for pings, without `forward-icmp`.

With `mitm`, all TCP is handled as in the last row. So is traffic to port 53 with `hijack-dns`.

All TCP and UDP counts towards statistics and is shown in the list of connections. In the first two rows, the size of the packets counts, with IP headers and packets that were sent again. Pings and other protocols do not count.

## Unknown users

What happens with a wrong `uuid` depends on the `transport`:

| `transport` | Result |
| --- | --- |
| `reality` with `fallbacks` | Goes to the matching fallback |
| Any other | Is told that it was rejected, then disconnected |

`reality` with a `target` but no `fallbacks` belongs to the second row. Connections that do not pass REALITY always go to `target`.
