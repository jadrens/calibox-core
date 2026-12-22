**`x-padding-bytes`**: `integer` | `string`

The length of the random padding, as a number or a range such as `'100-1000'`. Default value is `100-1000`. It cannot be turned off.

**`x-padding-obfs-mode`**: `boolean`

Whether to customize where the padding goes and what it looks like. Default value is `false`. While off, the padding is put in the `Referer` header and the next four `x-padding-*` fields have no effect.

**`x-padding-placement`**: `string`

Where the padding goes. Available values: `query-in-header`, `header`, `query`, `cookie`. Default value is `query-in-header`.

**`x-padding-key`**: `string`

The name of the query parameter or cookie. Default value is `x_padding`.

**`x-padding-header`**: `string`

The HTTP header that holds the padding. Default value is `X-Padding`.

**`x-padding-method`**: `string`

How the padding is generated. Available values: `repeat-x`, `tokenish`. Default value is `repeat-x`.

**`session-id-placement` / `seq-placement`**: `string`

Where the session ID and the upload sequence number go. Both ends must match. Available values: `path`, `query`, `header`, `cookie`. Default value is `path`.

**`session-id-key` / `seq-key`**: `string`

The names of the session ID and the sequence number. Both ends must match. They default to `X-Session` and `X-Seq` in a `header`, and to `x_session` and `x_seq` in a `query` or `cookie`. Not used with `path`.

**`uplink-data-placement`**: `string`

Where `packet-up` puts the uploaded data. Available values: `auto`, `body`, `header`, `cookie`. Default value is `auto`. `header` and `cookie` require `mode: packet-up`.

**`uplink-data-key`**: `string`

The name used when the data goes in a `header` or `cookie`. Defaults to `X-Data` and `x_data` respectively.

**`sc-max-each-post-bytes`**: `integer` | `string`

The most bytes one `packet-up` request carries. A number or a `'min-max'` range. Default value is `1000000`. The server rejects larger requests.

**`server-max-header-bytes`**: `integer`

The largest request header, in bytes. Default value is `8192`. When data goes in a `header` or `cookie`, the client uses it to work out how much fits in each request.
