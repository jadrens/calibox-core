---
title: REALITY / Vision / DirTLS
sidebar_position: 1.5
section: wrapper
---

# REALITY / Vision / DirTLS

- **REALITY** borrows the handshake of another website, so that the connection looks like a visit to that website.
- **Vision** is an addition to REALITY. It hides the TLS-in-TLS fingerprint and avoids repeated encryption for better performance.
- **DirTLS** swaps the application's TLS 1.3 `ClientHello` on the way and hides the real information in ECH, where it looks like GREASE. It aims to remove every trace of TLS in TLS, and to lower handshake delay and encryption cost.

These three build on each other and form the `reality` transport of [VLESS](/docs/protocols/vless/). Each one needs those before it, so DirTLS cannot be used alone.

![How REALITY, Vision and DirTLS differ](/diagrams/en/reality-vision-dirtls.svg)

| | Needs | Trace of TLS in TLS | Data encrypted | Works with Xray |
| --- | --- | --- | --- | --- |
| REALITY | Nothing | Yes | Twice | Yes |
| Vision | REALITY | Hidden by padding | Once if the target uses TLS 1.3 | Yes |
| DirTLS | REALITY and Vision | None | Once | No, both ends must be Calibox |

The row for DirTLS is about targets with TLS 1.3. Others use REALITY and Vision, see [Three handshake paths](#three-handshake-paths).

## Turn on DirTLS

DirTLS has no `type` of its own. It is a switch of the `reality` transport of VLESS, at `transport.config.ext.dirtls`. Both ends must be Calibox, and both must turn it on.

**You already use REALITY + Vision**: add the same `ext` to `config` on the server and on the client. The rest stays:

```yaml
transport:
  type: reality
  config:
    # Your REALITY settings
    flow: xtls-rprx-vision
    ext:
      dirtls:
        enable: true
        secret: '<DirTLS secret>'
```

Change the server first, then the clients. Clients without DirTLS can still connect to that server with ordinary REALITY.

**You start from nothing**: generate the keys first. The private key only goes into the server. Both ends need the others:

```sh
openssl genpkey -algorithm X25519 -out reality.pem
openssl pkey -in reality.pem -outform DER | tail -c 32 | basenc --base64url | tr -d =          # private key
openssl pkey -in reality.pem -pubout -outform DER | tail -c 32 | basenc --base64url | tr -d =  # public key
openssl rand -hex 4    # short-id
openssl rand -hex 16   # DirTLS secret
uuidgen                # UUID
```

The server. `server-name` and `target` are the same real website, which must support TLS 1.3:

```yaml
inbounds:
  - name: vless-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-name: www.example.com
        target: 'www.example.com:443'
        private-key: '<private key>'
        short-ids: ['<short-id>']
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: '<DirTLS secret>'

route:
  - DST-GEOIP,LAN,REJECT
  - MATCH,DIRECT
```

The client. `server-name`, `short-id`, the UUID and the DirTLS secret are those of the server:

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: my-server
    type: vless
    server: '<server address>'
    port: 443
    uuid: '<UUID>'
    transport:
      type: reality
      config:
        server-name: www.example.com
        public-key: '<public key>'
        short-id: '<short-id>'
        flow: xtls-rprx-vision
        ext:
          dirtls:
            enable: true
            secret: '<DirTLS secret>'

route:
  - DST-GEOIP,LAN,DIRECT
  - MATCH,my-server
```

### Check that it works

> Warning: a website that opens does not prove that DirTLS is in use. Without DirTLS, connections fall back to ordinary REALITY and Vision, and still work.

Set [`config.log-level`](/docs/config/config/) to `debug` on the client, open an HTTPS website, and look at the log:

| Client log | Meaning |
| --- | --- |
| `dirtls client splice negotiated` or `dirtls splice negotiated` | DirTLS is in use |
| `dirtls upgraded in place to REALITY` | The target has no TLS 1.3, so this connection changed to REALITY without reconnecting |
| `dirtls REALITY fallback negotiated` | This connection uses ordinary REALITY |

Some connections with REALITY are normal, for example if the target does not support TLS 1.3, or if the [padding](#padding-looking-like-chrome-s-grease) calls for it. If the first message never appears, check this table:

| What you see | Cause |
| --- | --- |
| `requires a Vision flow` at startup | `flow: xtls-rprx-vision` is missing |
| `needs a secret` at startup | DirTLS is on, but `secret` is missing |
| The first HTTPS website fails, later ones work, but always with REALITY | `secret` differs between the ends, or DirTLS is off on the server |
| Everything works, but always with REALITY | DirTLS is off on the client |

For all options, see the [VLESS inbound](/docs/config/inbounds/vless/#transport-config-ext) and the [VLESS outbound](/docs/config/outbounds/vless/#transport-config-ext).

## REALITY

REALITY (`calibox-reality`) needs no domain or certificate of your own. The server names a real website with TLS 1.3 as its `target`, and the client starts a handshake with the domain of that website:

1. The client derives an authentication key with the X25519 public key of the server. It puts its version, a timestamp and the `short-id`, encrypted, into the session ID of the `ClientHello`.
2. If this is valid, the server gets a real handshake from `target` and answers the client with the same record structure, which it caches for 5 minutes. It signs a temporary certificate with the authentication key, so the client can tell that this is the real server.
3. If not, the server forwards the connection unchanged to `target` or to a matching entry in `fallbacks`. A prober sees the real website and its certificate.

### Post-quantum, version and fingerprint options

These options apply only to ordinary REALITY handshakes, that is, Path C and PQ mode: `mldsa65-*`, `ver-limit`, `client-ver` (default `26.3.27`), the Chrome 155 fingerprint, and `X25519MLKEM768` (`0x11ec`). They do not affect `dirtls.secret` splicing or upgrades.

## Vision

When you visit an HTTPS website through a TLS-based transport, the data is encrypted twice, and the packet sizes of the inner TLS handshake are easy to recognize. Vision (`flow: xtls-rprx-vision`) pads the first packets to hide their sizes. It then forwards the inner data, which is already encrypted, without encrypting it again.

| Command | Meaning |
| --- | --- |
| `0` | Padding, with more padded data to come |
| `1` | End of padding, the outer encryption stays |
| `2` | End of padding, switch to direct forwarding |

It only switches to direct forwarding if the inner connection is TLS 1.3, its cipher is not CCM_8, and it is at the boundary of an encrypted record.

## DirTLS

[Turn on DirTLS](#turn-on-dirtls) shows how to configure DirTLS (`calibox-dirtls`). It avoids double TLS 1.3 encryption and extra TCP round trips. [How DirTLS Was Designed](/docs/protocols/dirtls-design/) explains the reasons behind it.

### Three handshake paths

![DirTLS REALITY UpgradeTag 3-path handshake](/diagrams/en/dirtls-handshake.svg)

Plaintext ports (21/22/23/25/80/110/143/587/3306/5432/6379/11211/27017) and known server-first targets go straight to REALITY/Vision. Other flows wait up to `350 ms` for the `ClientHello` of the application, then take one of three paths:

1. **Path A, direct splice.** The origin returns a TLS 1.3 `ServerHello`. The existing TCP connections are spliced directly, and the REALITY `target` is not dialed.
2. **Path B, `UpgradeTag` in-place upgrade.** The origin returns a TLS 1.2 `ServerHello` or a `HelloRetryRequest`. The server sends a synthetic tagged `ServerHello` and upgrades the connection to REALITY TLS 1.3 in place. If the upgrade fails, REALITY is redialed. The server also upgrades in place when the origin sends an alert, closes without an answer, cannot be reached, or has not answered after 7 seconds. The client then gets the origin's answer or the end of the stream on the same connection and does not redial. If the client closes the connection before that, the server stops dialing the origin and sends nothing.
3. **Path C, fallback and probing defense.** Valid clients open a Chrome 155 REALITY handshake. For invalid probes, the raw initial fragments are replayed to `target` or to a matching entry in `fallbacks`. PROXY protocol v1/v2 and `rxcap`/`txcap` rate caps are optional.

### The hidden block in the ClientHello

The client replaces the SNI with the cover name and puts an encrypted block of 32 bytes in front of the application's ECH payload. If the application sends no ECH, the block has 64 bytes and comes with an ephemeral key. Without the keys, it looks like the random data of GREASE ECH.

| Field | Bytes |
| --- | --- |
| Version, whether a port is present, target type | 1 |
| User | 2 |
| Timestamp | 4 |
| Port, only when not `443` | 0 or 2 |
| IP address | 0, 4, or 16 |
| Domain, compressed by character frequency and padded with zeros | Remainder |

- Two layers encrypt it, each a four-round Feistel cipher with HMAC-SHA512. The outer key comes from `dirtls.secret`, the inner one from the user. A change of any bit of the ClientHello garbles the whole block, and the connection goes to `target`.
- The clocks may differ by `60` seconds. The server remembers used blocks and refuses replays.
- When the application sends no ECH, the 64-byte block carries an ephemeral X25519 public key negotiated against the server's static private key, binding both the hidden block and any in-place upgrade to the server's static key.
- When the application sends ECH, the 32-byte block has no room for an ephemeral key, so the keys for the hidden block and for the in-place upgrade handshake depend only on `dirtls.secret` and the user's `uuid`, without using the server's static private key. Give each user on a shared server a separate `uuid`; if those keys leak later, earlier recorded handshakes reveal the target domains in the hidden blocks, though not the content protected by the origin's TLS.
- For an in-place upgrade, the client sends an ephemeral X25519 key in its first application record and exchanges it with the server's ephemeral key before any data is sent.

### Padding: looking like Chrome's GREASE

Chrome sends random data in place of ECH even to websites that do not support it. This is called GREASE. So the ECH extension itself is not suspicious, but its size follows a pattern: the payload always has `144`, `176`, `208` or `240` bytes, a quarter of the time each.

The hidden block makes the payload longer. A size that Chrome never uses, or one that is far too common, could give the connection away. So both the sizes and their shares have to stay those of a normal Chrome:

![How the size of the ECH payload changes](/diagrams/en/dirtls-grease.svg)

| ECH payload from the application | Size on the line | Carried by |
| --- | --- | --- |
| `144`, `176`, `208` | `32` more: `176`, `208`, `240` | DirTLS |
| `240` | `144` | REALITY, since more would exceed Chrome's largest size |
| No ECH | One of the four sizes at random, with random data after the hidden block | DirTLS |
| Any other size, or an application other than Chrome, such as Firefox | One of the four sizes at random | REALITY, which looks like Chrome |

- The size on the line only depends on the original one. If a domain is too long for the hidden block, the first three sizes use REALITY as well, but still with `32` more bytes, so that no size becomes too common.
- A connection that uses REALITY instead takes one more round trip, and Vision still hides the traces of TLS in TLS. This is about a quarter of the connections from Chrome.
- This is the default. [`max-ech` and `ech-overflow`](/docs/config/outbounds/vless/#transport-config-ext) change it. `ech-overflow: ignore` uses DirTLS even if the size is too large or not one of Chrome's, but can send sizes that Chrome never uses, such as `272` bytes, which are easier to recognize. `ech-overflow: side-channel` uses DirTLS for `240` bytes as well, see the next section.

### Side channel

With `ech-overflow: side-channel`, connections with a payload of `240` bytes are spliced too. They still have `144` bytes on the line, so the shares of the four sizes stay the same:

| Where | What |
| --- | --- |
| ECH payload of the connection | The `32`-byte hidden block and the first `112` bytes of the application's payload |
| Side channel | The first `16` bytes of the hidden block as a name, the last `128` bytes of the application's payload, and padding of a random size |

- The client sends on the side channel first and then sends the `ClientHello`. The server dials the origin as soon as it has opened the hidden block, and waits for the rest at the same time. It sends the `ClientHello` to the origin once it has both parts, in whichever order they arrive.
- The server waits for up to `1` second. Without the rest, it upgrades the connection to REALITY in place, and the client sends the whole `ClientHello` again without a new connection.
- Only connections with a valid hidden block wait. Those of probers still go to `target` at once.
- The side channel is an ordinary REALITY connection of the same user. It opens in the background when the node has a connection to carry, which does not wait for it. The server answers once it has found the `ClientHello` that a part belongs to. Without an answer within `10` seconds, the client closes the side channel and waits `30` seconds before it tries again, later up to 10 minutes.
- An answer that takes much longer than usual means that a packet was lost. From then on, each part is sent twice, and four times after another loss. Every copy has a side channel of its own, and the first one to arrive is enough. Once the line is calm, the number goes back to one in steps. Copies within one TCP connection would all wait for the lost packet, hence the separate connections.
- Both connections have to reach the same server process. Do not use it behind a load balancer with several servers.
- The price is one more long-lived connection. It sends data at almost the same time as a new connection starts, so an observer might link the two.

### Circuit breaker

The client keeps the state of targets. The circuit breaker trips after 2 failures within `30s` and stays open for `30s`–5 min. Origins without TLS 1.3 are cached for 10 min. Unresponsive origins are backed off for `30s` to 10 min. Each table holds at most `4096` entries.

See [Overview](/docs/config/overview/), [inbounds](/docs/config/inbounds/), and [outbounds](/docs/config/outbounds/) for YAML syntax.
