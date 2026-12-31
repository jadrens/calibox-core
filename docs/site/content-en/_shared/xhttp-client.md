**`headers`**: `object`

Extra request headers. Optional. It cannot contain `host`; use the `host` field instead.

`User-Agent` sets which browser to imitate. It can be `chrome`, `firefox`, `safari`, `edge`, `curl`, `golang` or the full text. Defaults to `chrome`. The first four also add the other headers that the browser sends.

With HTTP/2, the settings of the connection, the window sizes, the priority of requests and the order of the headers are those of the browser too. For `edge`, `curl`, `golang` and unknown text they are those of Chrome. The TLS handshake does not imitate a browser.

**`uplink-http-method`**: `string`

The HTTP method used for uploads. Default value is `POST`. `GET` requires `mode: packet-up`.

**`session-id-table`**: `string`

The characters used to generate session IDs. Optional. If not specified, a random UUID is used. Accepts the characters themselves (letters, digits and other URL-safe characters), or one of the presets `ALPHABET`, `Alphabet`, `alphabet`, `BASE36`, `base36`, `Base62`, `HEX`, `hex`, `number`.

**`session-id-length`**: `integer` | `string`

The length of the session ID. Required with `session-id-table`. A number or a `'min-max'` range. An error is raised if too few combinations are possible.

**`uplink-chunk-size`**: `integer` | `string`

The length of each piece when data goes in a `header` or `cookie`, at least `64`. A number or a `'min-max'` range. Defaults to `3000-4000` for `header` and `2048-3072` for `cookie`.

**`sc-min-posts-interval-ms`**: `integer` | `string`

The shortest wait between two `packet-up` uploads, in milliseconds. A number or a `'min-max'` range. Default value is `30`.

**`no-grpc-header`**: `boolean`

Whether to leave out `Content-Type: application/grpc` on streaming uploads. Default value is `false`.

**`xmux`**: `object`

Connection reuse. Optional. If not specified, it uses `max-connections: 3`, `h-max-request-times: 600-900` and `h-max-reusable-secs: 1800-3000`. If any field is set, the others default to no limit. Every field but the last takes a number or a `'min-max'` range, and `0` means no limit.

- `max-concurrency`: how many proxied connections share one connection. Cannot be used with `max-connections`.
- `max-connections`: how many connections to open at most.
- `c-max-reuse-times`: how many times a connection is reused.
- `h-max-request-times`: how many HTTP requests a connection carries.
- `h-max-reusable-secs`: how many seconds a connection stays reusable.
- `h-keep-alive-period`: the interval between HTTP/2 PINGs, in seconds. `0` does the same as Chrome: nothing on an idle connection, and one PING when the connection is used again after nothing arrived for `10` seconds. A negative number turns them off.

**`download-settings`**: `{ server, port, config }`

Sends downloads through another address. Optional. `server` and `port` are required. `config` takes the fields of `type: xhttp`, except another `download-settings`.
