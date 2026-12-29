**`fill-holes`**: `boolean`

Whether to send lost TCP segments again, unchanged, and to report holes with SACK, as real TCP does. The default is `false`. Set it on the client only; the server follows. If the server is too old, a warning is printed and the option has no effect.

Without it, lost TCP segments are never sent again, and devices that reassemble the TCP stream can tell. The repeated segments are for appearance only: the receiver discards them, and ADTP still recovers the lost data, so latency does not change. The price is extra traffic of about the loss rate, and both ends keep the data that was sent and not yet acknowledged, up to about 32 MiB per connection.
