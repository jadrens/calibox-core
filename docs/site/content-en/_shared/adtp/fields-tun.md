**`tun-name` / `tun-ip`**: `string`

The name of the dedicated TUN interface and its point-to-point CIDR. Optional. These options are only valid for the `tun` mode. The CIDR must be of the same address family as the server or listen address. If not specified, a free `100.127.x.1/30` is used for IPv4 and a random `fdxx:xxxx:xxxx::1/126` for IPv6. A server on `[::]` has both. With either of them set, a client can only have one connection.
