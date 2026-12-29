---
title: "Paths with high loss: ADTP and tsubasa"
sidebar_label: Paths with high loss
sidebar_position: 5
description: Keep the speed when many packets get lost, choose what it looks like, and tune it.
---

# Paths with high loss: ADTP and tsubasa

Ordinary proxies use TCP, which slows down and resends when packets get lost. The FEC mode of ADTP and tsubasa send some repairs as well. The receiver computes lost data from them without waiting, and random loss does not lower the speed.

Below 1% loss there is little difference. Try [DirTLS](/docs/guide/dirtls/) first.

| | ADTP | tsubasa |
| --- | --- | --- |
| Packages | All | Only those with `-noncommercial` in the name |
| Commercial use | Allowed | **Not allowed** |
| How to use it | As the transport of VLESS, Shadowsocks or LFP | Its own inbound and outbound |

See the [benchmarks](/docs/other/benchmarks/#adtp-and-tsubasa) for their speed. If you are not sure, start with ADTP.

## Choose the outside first

| Network | ADTP | tsubasa |
| --- | --- | --- |
| UDP works, no inspection | `adtp-udp` | `transport: udp` |
| UDP works, needs a disguise | `adtp-udp-quic` | `look: quic` |
| UDP is throttled or blocked | `adtp-ftcp`, or `adtp-ftcp-tls` with a disguise | `transport: faketcp` |

Fake-TCP looks like TCP but needs privileges. On Linux the service of the packages has them. On Windows, run as administrator. On Android it needs root.

To find out whether UDP is throttled, start with `adtp-udp`. If the speed always stops at the same value or drops a lot in the evening, compare it with `adtp-ftcp`.

## ADTP

Both ends need the same version of Calibox. `openssl rand -hex 32` creates the `<PSK>` and `uuidgen` the UUID.

Server, with UDP `443` allowed:

```yaml
inbounds:
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: adtp-udp-quic
      config:
        psks: ['<PSK>']
        cipher: auto
        target: 'www.example.org:443'   # must be a website with HTTP/3
        mode: fec

route:
  - DST-GEOIP,LAN,REJECT
  - MATCH,DIRECT
```

Client:

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-adtp
    type: vless
    server: '<server address>'
    port: 443
    uuid: '<UUID>'
    transport:
      type: adtp-udp-quic
      config:
        sni: www.example.org            # the same website as target
        psk: '<PSK>'
        cipher: auto
        mode: fec

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-adtp
```

For another outside, only change `transport` on both ends. For `adtp-ftcp`:

```yaml
transport:
  type: adtp-ftcp
  config:
    cipher: auto
    psks: ['<PSK>']      # in the client: psk: '<PSK>'
    mode: fec
```

> Note: VLESS does not encrypt. Without REALITY or TLS outside, set a `cipher` and a PSK and do not keep the default `none`.

### Tune it

The defaults suit most paths, so leave them at first. If you need to, change one thing at a time:

| Goal | Change |
| --- | --- |
| Steadier games and calls, more traffic is fine | `dial: -25` or `-50` in the client |
| Save traffic | `dial: 25` in the client |
| The path has a fixed limit and the speed goes up and down | `max-rate-bps`, a little below the limit, in bytes per second |
| New connections speed up slowly | `startup: aggressive`. The client sets it for uploads, the server for downloads |
| Very little loss, and the CPU should do less | `mode: retransmit` in the client |

See the [config of ADTP](/docs/protocols/adtp/#configuration) for every option.

## tsubasa

Both ends need a package with `-noncommercial` in its name. `openssl rand -hex 16` can create the password.

Server:

```yaml
inbounds:
  - name: tsubasa-in
    type: tsubasa
    listen: '0.0.0.0:443'
    password: '<password>'
    transport: auto
    look: quic
    look-site: 'www.example.org:443'

route:
  - DST-GEOIP,LAN,REJECT
  - MATCH,DIRECT
```

Client:

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-tsubasa
    type: tsubasa
    server: '<server address>'
    port: 443
    password: '<password>'
    transport: auto             # UDP, and Fake-TCP when UDP does badly
    look: quic
    look-name: www.example.org

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-tsubasa
```

`transport: auto` needs both TCP and UDP `443` allowed on the server. See the [Tsubasa outbound](/docs/config/outbounds/tsubasa/) for every option.

## Use your own domain and certificate

If your server has its own domain and certificate and runs an ordinary HTTP site (for example on `127.0.0.1:8080`), replace `target` or `look-site` with `http-target`. Visitors on port `443` see your certificate and website without configuring TLS or HTTP/3 on the web server itself.

ADTP server (`adtp-udp-quic` or `adtp-ftcp-tls`):

```yaml
    transport:
      type: adtp-udp-quic
      config:
        psks: ['<PSK>']
        cipher: auto
        http-target:
          dest: '127.0.0.1:8080'
          cert-file: /etc/ssl/site.crt
          key-file: /etc/ssl/site.key
        mode: fec
```

On the client, set `sni` to your certificate's domain (for example `sni: site.example.org`).

tsubasa server (`look: quic` or `look: tls`):

```yaml
inbounds:
  - name: tsubasa-in
    type: tsubasa
    listen: '0.0.0.0:443'
    password: '<password>'
    transport: auto
    look: quic
    http-target:
      dest: '127.0.0.1:8080'
      cert-file: /etc/ssl/site.crt
      key-file: /etc/ssl/site.key
```

On the client, set `look-name` to your certificate's domain (for example `look-name: site.example.org`). With `transport: auto`, strangers reach the website over both UDP (HTTP/3) and TCP (TLS) on port `443`.

## Choose automatically

If the path changes, put several outbounds in a group, and Calibox uses the one with the lowest latency:

```yaml
groups:
  - name: auto
    type: url-test
    proxies: [my-adtp, my-server]
    tolerance: 50               # only switches if another is over 50 ms faster
```

It compares latency, not speed. If speed matters more, use `type: fallback` with your first choice at the front.
