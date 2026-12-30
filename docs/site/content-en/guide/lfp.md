---
title: "LFP: the same latency for TCP and TLS"
sidebar_label: LFP
sidebar_position: 4
description: Websites cannot tell a proxy from the gap between TCP and TLS latency. With REALITY or a QUIC look outside.
---

# LFP: the same latency for TCP and TLS

With an ordinary proxy, the proxy server answers the TCP connection of the website, but your computer answers the TLS handshake. The two latencies differ, which reveals the proxy. LFP carries IP packets, so both are the full latency between you and the website. See [LFP](/docs/protocols/lfp/) for how it works.

You only need LFP if this matters to you. Its TCP handshake travels the whole way, so new connections are slower than with [DirTLS](/docs/guide/dirtls/).

| Outside | Suited for |
| --- | --- |
| [REALITY](#reality-outside) | Paths with little loss, or networks that throttle UDP |
| [QUIC look](#quic-look-outside) | Paths with more loss where UDP works well |

With TCP outside, both layers resend lost packets and the speed drops a lot. The QUIC look uses ADTP, which repairs the loss, so this does not happen.

## What the server needs

- Linux 5.2 or later with `/dev/net/tun`. Some OpenVZ and container servers do not have it.
- The systemd service of the packages already has `CAP_NET_ADMIN`.
- With Docker or `ufw`, allow the interface of LFP:

  ```sh
  sudo iptables -I FORWARD -i lfp0 -j ACCEPT
  sudo iptables -I FORWARD -o lfp0 -j ACCEPT
  ```

- Tunnels use `10.213.0.0/16` by default. If the network of the server overlaps with it, choose another range with [`pool`](/docs/config/inbounds/lfp/).

## REALITY outside

Create the keys, the `short-id` and the UUID with `calibox-core keygen reality`, `openssl rand -hex 4` and `uuidgen`.

Server:

```yaml
inbounds:
  - name: lfp-in
    type: lfp
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-names: [www.example.org]
        target: 'www.example.org:443'
        private-key: '<private-key>'
        short-ids: ['<short-id>']

route:
  - MATCH,DIRECT
```

Client:

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-lfp
    type: lfp
    server: '<server address>'
    port: 443
    uuid: '<UUID>'
    dns: ['tls://1.1.1.1']       # asked through the tunnel, for addresses near the server
    transport:
      type: reality
      config:
        server-name: www.example.org
        public-key: '<public-key>'
        short-id: '<short-id>'

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-lfp
```

`reality` in LFP cannot have `flow` or `ext`, so DirTLS and `http-target` are not available. To use your own domain, point `target` at your own HTTPS website, such as nginx at `127.0.0.1:8443`.

## QUIC look outside

It looks like Chrome visiting a website over QUIC. `openssl rand -hex 32` creates the `<PSK>`. Allow UDP `443` on the server.

Server:

```yaml
inbounds:
  - name: lfp-in
    type: lfp
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: adtp-udp-quic
      config:
        psks: ['<PSK>']
        cipher: auto
        target: 'www.example.org:443'   # must be a website with HTTP/3

route:
  - MATCH,DIRECT
```

In the client, only `transport` differs:

```yaml
outbounds:
  - name: my-lfp
    type: lfp
    server: '<server address>'
    port: 443
    uuid: '<UUID>'
    dns: ['tls://1.1.1.1']
    transport:
      type: adtp-udp-quic
      config:
        sni: www.example.org            # the same website as target
        psk: '<PSK>'
        cipher: auto
```

`target` should be at the IP of the server, or a DNS query reveals the difference. Networks that throttle or block QUIC treat it the same way.

## Keep the latencies the same

In these cases the server opens a new TCP connection, and the latencies differ again:

- A rule on the server chooses an outbound other than `DIRECT`, `wireguard` or `lfp`.
- [`mitm`](/docs/config/mitm/) is on, or the [`sniffer`](/docs/config/sniffer/) has to read the connection.
- The user has a traffic limit, or [`qos`](/docs/config/qos/) applies.

So keep the rules on the server simple, and route in the client.

If websites should see the TCP fingerprint of your system instead of that of Calibox, use [TUN](/docs/guide/routing/#capture-the-whole-computer) in the client, without `linux.auto-redirect`.

## Through a relay

The relay receives with an LFP inbound and passes on with an LFP outbound. TCP packets go through unchanged, so the latencies stay the same:

```yaml
inbounds:
  - name: lfp-in
    type: lfp
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID of the client>'
    transport:
      type: reality
      config:
        server-names: [www.example.org]
        target: 'www.example.org:443'
        private-key: '<private-key of the relay>'
        short-ids: ['<short-id of the relay>']

outbounds:
  - name: landing
    type: lfp
    server: '<address of the exit>'
    port: 443
    uuid: '<UUID of the exit>'
    transport:
      type: reality
      config:
        server-name: www.example.org
        public-key: '<public-key of the exit>'
        short-id: '<short-id of the exit>'

route:
  - MATCH,landing
```

[Port forwarding](/docs/guide/relay/#port-forwarding) and a [chain in the client](/docs/guide/relay/#chain-in-the-client) also work and do not affect LFP.
