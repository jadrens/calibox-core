> 警告：在 `fake-ip` 模式下，`dns-filter` 中取决于 IP 的规则，例如 `DST-GEOIP,CN` 或 `DST-IP-CIDR,0.0.0.0/8`，对发送给代理服务器的域名不生效．域名由代理服务器自行解析，内核看不到该地址．需要按 IP 过滤时，将域名加入 `fake-ip-filter`，或使用 `redir-host` 模式．
