---
title: NaiveProxy inbound
sidebar_position: 14.083
---

# NaiveProxy inbound

Accepts [NaiveProxy](/docs/protocols/naive/) connections over HTTP/2, HTTP/3, and HTTP/1.1.

```yaml
inbounds:
  - name: naive-in
    type: naive
    listen: 0.0.0.0:443
    users:
      - { username: alice, password: '<password>' }
      # - user: bob
    tls:
      certs:
        - cert-file: ./cert.pem
          key-file: ./key.pem
    masquerade:
      type: file
      dir: ./www
    # network: [tcp, udp]
    # probe-resistance: true
    # fallback: 127.0.0.1:8080
    # allow-udp: true
```

## Options

**`users`**: `object[]`

Users allowed to connect, at least one. Each has a `username`, a non-empty `password`, and an optional `name`, or refers to a top-level [user](/docs/config/users/) with `user`. Usernames must be unique and cannot contain `:`.

**`tls`**: `object`

Server certificates. Without it, the inbound accepts cleartext HTTP/2 and HTTP/1.1 over TCP, which is only meant for use behind a reverse proxy that handles TLS. Required for HTTP/3.

**`network`**: `'tcp'` | `'udp'` | `string[]`

Networks to listen on. `tcp` serves HTTP/2 and HTTP/1.1, `udp` serves HTTP/3. Default: both with `tls`, otherwise `tcp`.

**`probe-resistance`**: `boolean`

Answers a wrong password or unauthenticated request like an ordinary website (serving `masquerade` for regular requests and `405` for `CONNECT`, without `Proxy-Authenticate`). Default: `true`. With `false`, unauthenticated `CONNECT` replies `407`, which reveals the proxy.

**`masquerade`**: `object`

The decoy website. Default: a `404` page. `type` is one of:

- `not-found`: a `404` page.
- `string`: fixed content from `status-code` (`200–599` except `407`, default `200`), `headers`, and `content`.
- `file`: static files from the directory `dir`, up to 16 MiB each.
- `proxy`: forwards to `url` (`http://`, `https://`, or `unix:`). `rewrite-host` sets `Host` to the target; `insecure` skips checking its certificate. Responses are limited to 16 MiB.

Requests without a login can hold at most 64 MiB of content in memory together. More is refused.

**`fallback`**: `string` | `{ server, port }`

Forwards connections that are not HTTP to this address unchanged. Optional.

**`fallback-for-alpn`**: `object`

Chooses the address by TLS ALPN. Keys are ALPN names, values have the format of `fallback`. Has no effect for `h2` and `http/1.1`. Optional.

**`allow-tcp`**: `boolean` / **`allow-udp`**: `boolean` / **`udp-over-tcp`**: `boolean`

Whether TCP and UDP may be forwarded. All default to `true`. UDP needs both `allow-udp` and `udp-over-tcp`.

**`quic-congestion-control`**: `'bbr'` | `'cubic'` | `'reno'`

Congestion control for HTTP/3. Default: `'bbr'`.

**`stream-receive-window`** / **`connection-receive-window`**: `integer` | `string`

Receive windows of one request and of the whole connection, such as `8MiB`. Defaults: 6 MiB and 15 MiB.

**`tfo`**: `boolean | 'auto'`

Whether to enable TCP Fast Open on the listening socket. Default: `false`. `auto` enables it on supported platforms; clients decide whether to use it.

**`tcp-congestion`**: [`object`](/docs/config/outbounds/vless/#transport-config-tcp-congestion)

TCP congestion control. Optional. Keeps the system default when omitted.
