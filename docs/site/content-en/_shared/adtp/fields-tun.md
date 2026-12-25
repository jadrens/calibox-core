**`tun-name` / `tun-ip`**: `string`

The name of the dedicated TUN interface and its point-to-point CIDR. Optional. These options are only valid for the `tun` mode. If not specified, `100.127.x.1/30` is assigned automatically. With either of them set, a client can only have one connection.
