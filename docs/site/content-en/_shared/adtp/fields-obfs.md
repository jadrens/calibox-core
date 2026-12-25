**`obfs-password`**: `string`

The scrambling password of `adtp-udp-obfs`, `4–4096` bytes long and the same on both ends. Required for `adtp-udp-obfs` and not valid for other transports. Use a long random one. It only hides what the packets look like and does not replace `cipher`.
