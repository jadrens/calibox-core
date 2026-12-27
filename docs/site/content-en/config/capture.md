---
title: capture
sidebar_position: 13
---

# capture

```yaml
capture:
  enable: true                   # Record all connections. Default: false
  # persist: true                # Keep records after a restart. Default: true
  # max-entries: 2000            # Number of records to keep, 1-10000. Default: 2000
  # max-body-size: 65536         # Bytes to keep of each HTTP body, 0-4194304. 0: no bodies. Default: 65536
  # max-connection-size: 1048576 # Bytes of content to keep of each connection. 0: no content. Default: 1048576
  # max-size: 536870912          # Bytes that all content may use. Default: 536870912
```

Records all connections that go through calibox, with the program they come from and the rule and node they use. It adds no overhead when both `capture` and [`mitm`](/docs/config/mitm/) are disabled.

| Traffic | What is recorded |
| --- | --- |
| HTTP, WebSocket | Requests, responses and messages |
| HTTPS, WSS | Domain, ALPN, TLS version and the encrypted data. Hosts that `mitm` decrypts are like HTTP |
| QUIC | Domain, QUIC version and the encrypted packets |
| SSH | The versions of both sides and the encrypted data |
| DNS | Name and type of the query, and the messages, also when calibox answers |
| ICMP | Requests and replies |
| Other TCP and UDP | The raw data |

Each record belongs to a connection, which is identified by the network, the source address and port, and the destination address and port. A TCP connection ends when a side sends FIN or RST, a UDP session after it was idle for a while. Several requests in one HTTP connection have a record each.

While it is enabled, calibox looks for the program of each connection, unless [`find-socket`](/docs/config/perf/#find-socket) or [`find-process`](/docs/config/perf/#find-process) is `off`. Records also have the ASN of the destination if [`load-asndata`](/docs/config/perf/#load-asndata) is `always` or a rule uses the ASN data.

**`enable`**: `boolean`

Whether to enable traffic capture. Default value is `false`. It can be changed at runtime with `PATCH /capture/status`.

**`persist`**: `boolean`

Whether to keep records after a restart. Default value is `true`, which saves them to `<data-dir>/capture.db`. When set to `false`, they are in `capture.tmp.db`, which is cleared when calibox exits or starts.

**`max-entries`**: `integer`

The maximum number of records kept. The oldest ones are dropped first. Default value is `2000`. The valid range is `1–10000`.

**`max-body-size`**: `integer`

The maximum number of bytes to save of each HTTP body. Default value is `65536` (64 KiB). The valid range is `0–4194304` (4 MiB). When set to `0`, bodies are not saved.

**`max-connection-size`**: `integer`

The maximum number of bytes of content to save of each connection, with all its requests. Default value is `1048576` (1 MiB). It cannot be greater than `max-size`. After that the connection works as before and its size is still counted, but no more content is saved. When set to `0`, no content is saved. It can be changed at runtime with `PATCH /capture/status`.

**`max-size`**: `integer`

The maximum number of bytes that the content of all records uses. The oldest records are dropped first. Default value is `536870912` (512 MiB).

## Storage & Streaming

- Content is in an SQLite database on the disk. The memory only has a summary of each record.
- Writes are asynchronous. Content that waits to be written uses at most 32 MiB of memory. If the disk is too slow, the rest is dropped, and connections are not affected.
- Each record has at most `16384` saved frames.
- Records are read through the [capture API](/docs/other/webapi/capture/).
