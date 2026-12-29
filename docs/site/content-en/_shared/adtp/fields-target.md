**`target`**: `string`

The real website to show to strangers, as `host:port` or a local port (never pointing back to the listener itself), mutually exclusive with [`http-target`](#http-target). Valid for `adtp-udp-quic` (optional, must support HTTP/3; when neither `target` nor `http-target` is set, strangers get no answer) and for `adtp-ftcp-tls` (either `target` or `http-target` is required; `target` must support TLS 1.3, unauthenticated, replayed, non-TLS or incomplete TCP connections are relayed to it unchanged from byte 0, and the server probes its post-`ServerHello` record count and lengths). It should be the same website as the `sni` of the clients. See [The disguise of `adtp-udp-quic`](/docs/protocols/adtp/#the-disguise-of-adtp-udp-quic) and [The disguise of `adtp-ftcp-tls`](/docs/protocols/adtp/#the-disguise-of-adtp-ftcp-tls).

**`http-target`**: `object`

Answers strangers instead of [`target`](#target). Server only, on `adtp-udp-quic` and `adtp-ftcp-tls`, and mutually exclusive with `target` (`adtp-ftcp-tls` requires one of the two). The server answers strangers with its own certificate and private key (HTTP/3 on `adtp-udp-quic`; `h2` or `http/1.1` over TLS on `adtp-ftcp-tls`, while connections that do not start with TLS are handled as plain HTTP) and reverse-proxies their requests to an ordinary HTTP site. Authenticated client handshakes copy the shape and record lengths measured from this certificate. Takes the same fields as REALITY's `transport.config.ext.http-target`:

- `dest`: the HTTP site, as `host:port`, a local port, or a Unix socket. Required.
- `cert-file` / `cert`: the certificate chain. `cert-file` is a PEM file path (resolved relative to the configuration file's directory), `cert` a list of inline PEM lines. Required; set exactly one.
- `key-file` / `key`: the private key, written the same way. Required; set exactly one.
- `host`: replaces the `Host` of every request, for a site that only answers its own name. Optional. By default the visitor's `Host` (`:authority` on HTTP/2 and HTTP/3) is kept.
- `alpn`: TLS ALPN offered on `adtp-ftcp-tls`, only `h2` and `http/1.1`. Default value is `[h2, http/1.1]`. Requests to `dest` always use HTTP/1.1.

Set the clients' `sni` to a domain covered by the certificate; clients need no other changes. If `dest` cannot be reached, visitors receive `502`.
