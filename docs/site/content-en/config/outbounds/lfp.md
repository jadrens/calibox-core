---
title: LFP outbound
sidebar_label: LFP
sidebar_position: 15.085
description: LFP client that needs no network interface.
tag: outbounds
---

# LFP outbound

```yaml typical
outbounds:
  - name: upstream-lfp
    type: lfp
    server: lfp.example.org
    port: 443
    uuid: '<UUID>'
    dns: ['tls://1.1.1.1']                # Asked through the tunnel
    transport:
      type: reality
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
```

```yaml full
outbounds:
  - name: upstream-lfp                          # Unique name. Required
    type: lfp                                   # Required
    server: lfp.example.org                     # Domain or IP. Required
    port: 443                                   # 1-65535. Required
    uuid: '<UUID>'                              # Required without user
    # user: alice                               # Instead of uuid, refers to the top-level users
    # dns: ['tls://1.1.1.1']                    # Asked through the tunnel. Default: dns.proxy-ns outside of it
    # allow-udp: true                           # Default: true
    # unsent-buffer: 48KiB                      # Unsent data in the socket, 4KiB-4MiB. Default: 48KiB
    <!-- quote: yaml-dial -->

    transport:                                  # As in the VLESS outbound. Required
      type: reality
      config:
        server-name: cover.example.org
        public-key: '<X25519 public key>'
        short-id: '<short id>'
```

An LFP client. Websites measure the same delay with TCP and with TLS, so they cannot tell from it that there is a proxy. It has its own TCP/IP stack, so it needs no root and no network interface, and works on all platforms. It supports TCP, UDP and pings. See [LFP](/docs/protocols/lfp/) for how it works.

There are no tunnel addresses to set: the server takes care of them. After a change of network or a lost connection it connects again, and connections in the tunnel can go on for up to `60` seconds.

> Note: On lines with packet loss it is slower than VLESS. An `adtp-*` transport helps there.

**`name`**: `string`

Name of the node. Required and unique.

**`type`**: `string`

Must be `lfp`. Required.

**`server`**: `string`

Domain or IP of the server. Required. IPv6 addresses have no brackets.

**`port`**: `integer`

Port of the server. Required. `1–65535`.

**`uuid`**: `string`

UUID of the user. Required without `user`.

**`user`**: `string`

Refers to one of the top-level [`users`](/docs/config/users/) and takes its `uuid`. Cannot be combined with `uuid`.

**`dns`**: `list of strings`

DNS servers that are asked through the tunnel when this outbound gets a domain. Optional. Written as in the [WireGuard outbound](/docs/config/outbounds/wireguard/).

Without it, `dns.proxy-ns` resolves all domains outside the tunnel. The answers may then fit your location better than that of the server.

**`allow-udp`**: `boolean`

Whether to allow UDP. Defaults to `true`. With `false`, it does not carry pings either.

**`unsent-buffer`**: `string` or `integer`

The most unsent data that the outer TCP socket holds. It affects uploads. Defaults to `48KiB`. The valid range is `4KiB–4MiB`. A number without a unit means bytes.

On a busy line, a smaller value means a shorter delay for new connections. If it is too small, a fast line may not reach its full speed; try `128KiB` or more there. The same option of the [server](/docs/config/inbounds/lfp/) decides about the other direction. It only works on Linux and Android, and not for transports over UDP.

**`transport`**: `object`

The transport and its settings. Required, and must match the server. Types and settings are those of the [VLESS outbound](/docs/config/outbounds/vless/#transport). `reality` cannot have `flow` and `ext`.

`interface-name`, `bind-address`, `routing-mark`, `dialer-proxy` and `allowed-dialer-group` work as in the [VLESS outbound](/docs/config/outbounds/vless/).
