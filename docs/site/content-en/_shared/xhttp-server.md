**`no-sse-header`**: `boolean`

Whether to leave out the `Content-Type: text/event-stream` response header. Default value is `false`.

**`sc-max-buffered-posts`**: `integer`

How many out-of-order uploads are buffered per session. Default value is `30`.

**`sc-stream-up-server-secs`**: `integer` | `string`

How often the server sends padding to keep a `stream-up` connection alive, in seconds. A number or a `'min-max'` range. Default value is `20-80`.

**`h2-params`**: `object`

HTTP/2 server settings. Optional.

- `max-concurrent-streams`: the most streams per connection. Default value is `200`.
- `max-read-frame-size`: the largest frame to receive, in bytes. Default value is `16384`. The valid range is `16384–16777215`.
- `max-receive-buffer-per-connection` and `max-receive-buffer-per-stream`: the receive windows, in bytes. Default value is `1048576` for both.
- `send-ping-timeout`: how often to send a PING, in seconds. Default value is `0`, which sends none.
- `ping-timeout`: how long to wait for the PING reply before closing the connection, in seconds. Default value is `20`.
- `max-decoder-header-table-size`, `max-encoder-header-table-size`, `write-byte-timeout` and `permit-prohibited-cipher-suites`: accepted so that Xray settings carry over, but have no effect.
