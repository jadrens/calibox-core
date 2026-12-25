**`tun-name` / `tun-ip`**: `string`

专用 TUN 的网卡名与点对点 CIDR．可选．仅用于 `ftcp-mode` 的 `tun`．省略时自动分配 `100.127.x.1/30`．设置任意一项后，客户端只能有一条连接．
