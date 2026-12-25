**`obfs-password`**: `string`

`adtp-udp-obfs` 的加扰口令，长度为 `4–4096` 字节，两端必须一致．使用 `adtp-udp-obfs` 时必填，不能用于其他传输．建议使用随机生成的长口令．它只用来隐藏报文特征，不能代替 `cipher`．
