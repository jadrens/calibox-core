---
title: Relay and exit
sidebar_position: 3
description: Send traffic through a server with a good path, and reach websites from another one.
---

# Relay and exit

- **Relay**: a server near you with a good path. It only forwards.
- **Exit**: the server that reaches the websites. They see its IP address.

```text
client ──> relay ──> exit ──> website
```

If the exit is already fast enough, you need no relay. Another server adds latency and one more thing that can fail.

## Three ways

| | What the relay sees | Who chooses the exit | Suited for |
| --- | --- | --- | --- |
| [Port forwarding](#port-forwarding) | Only encrypted data | One port per exit | A relay that only forwards. The simplest way |
| [Chain in the client](#chain-in-the-client) | The address of the exit, but no content | The client | Several relays and exits of your own that you switch often |
| [Routing on the relay](#routing-on-the-relay) | The addresses you visit | The rules of the relay | Several users, or different protocols on the two parts |

If someone else runs the relay, use one of the first two. In both, the client encrypts directly with the exit.

This guide assumes that the exit is set up as in [Deploy DirTLS](/docs/guide/dirtls/).

## Port forwarding

The relay passes everything on to the exit unchanged. Forward TCP and UDP with nftables, with the IP of the exit in place of `198.51.100.20`:

```sh
sudo sysctl -w net.ipv4.ip_forward=1
sudo nft -f - <<'EOF'
table ip relay {
  chain prerouting {
    type nat hook prerouting priority dstnat;
    meta l4proto { tcp, udp } th dport 8443 dnat to 198.51.100.20:443
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    ip daddr 198.51.100.20 masquerade
  }
}
EOF
```

In the client, only `server` and `port` change. Everything else stays as for the exit:

```yaml
outbounds:
  - name: landing
    type: vless
    server: relay.example.net    # address of the relay
    port: 8443                   # port of the relay
    # everything else as for a direct connection to the exit
```

If the relay runs Docker or `ufw`, their firewall must also allow forwarding to the exit. These commands are lost after a reboot. To keep them, write them to `/etc/nftables.conf` and `/etc/sysctl.d/`. The exit sees every connection come from the relay.

> Note: The domain points to the exit and not to the relay. An observer who queries DNS notices that it is not at the IP they see. If the path to the relay is inspected, use one of the other ways, so that the relay has a domain of its own.

## Chain in the client

The client connects to the relay, and through it to the exit. The outbound of the exit names the relay in `dialer-proxy`:

```yaml
outbounds:
  - name: relay-a
    type: vless
    server: relay.example.net
    port: 443
    uuid: '<UUID of the relay>'
    transport:
      type: reality
      config:
        server-name: relay.example.net
        public-key: '<public-key of the relay>'
        short-id: '<short-id of the relay>'
        flow: xtls-rprx-vision

  - name: landing
    type: vless
    server: www.example.com
    port: 443
    uuid: '<UUID of the exit>'
    dialer-proxy: front          # goes through the choice of this group first
    transport:
      type: reality
      config:
        server-name: www.example.com
        public-key: '<public-key of the exit>'
        short-id: '<short-id of the exit>'
        flow: xtls-rprx-vision

groups:
  - name: front
    type: dialer
    proxies: [relay-a, DIRECT]   # the first is the default. DIRECT connects to the exit directly
    hide-and-seek: false         # shows it in the dashboard

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,landing
```

With a single relay, leave out the group and write `dialer-proxy: relay-a`.

The `route` of the relay must allow the exit. Outbounds with an `adtp-*` transport cannot have a `dialer-proxy`, but they can be the relay. See [`dialer-proxy`](/docs/config/group/#dialer-proxy-allowed-dialer-group) for all limits.

## Routing on the relay

The relay is a server and a client at once. Your client only knows the relay, and the relay chooses the exit. Config of the relay:

```yaml
inbounds:
  - name: vless-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID of the client>'
    transport:
      type: reality
      config:
        server-names: [relay.example.net]
        private-key: '<private-key of the relay>'
        short-ids: ['<short-id of the relay>']
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: '<DirTLS secret of the relay>'
          http-target:
            dest: '127.0.0.1:8080'
            cert-file: /etc/letsencrypt/live/relay.example.net/fullchain.pem
            key-file: /etc/letsencrypt/live/relay.example.net/privkey.pem

outbounds:
  - name: landing-us
    type: vless
    server: us.example.com
    port: 443
    uuid: '<UUID of the exit>'
    transport:
      type: reality
      config:
        server-name: us.example.com
        public-key: '<public-key of the exit>'
        short-id: '<short-id of the exit>'
        flow: xtls-rprx-vision

route:
  - DST-GEOIP,LAN,REJECT
  - DOMAIN-SUFFIX,example.org,DIRECT   # leaves from the relay
  - MATCH,landing-us
```

- The two parts can use different protocols. If packets get lost between relay and exit, use [ADTP](/docs/guide/lossy/) there.
- To give people different exits, define them in the top-level [`users`](/docs/config/users/) and write `IN-USER,alice,landing-us`.
- To keep TCP and TLS latency the same, use LFP on both parts. See [Through a relay](/docs/guide/lfp/#through-a-relay).

## Check

Test each part alone before you test the whole chain:

1. Connect the client directly to the exit.
2. Use only the relay (`MATCH,relay-a`).
3. Test the whole chain. The `ip` at `https://www.cloudflare.com/cdn-cgi/trace` should be that of the exit.
