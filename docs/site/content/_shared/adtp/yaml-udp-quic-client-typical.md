type: adtp-udp-quic
config:
  sni: www.example.com          # 与服务端的 target 是同一个网站
  psk: '<PSK>'                  # 由 openssl rand -hex 32 生成，两端一致
  cipher: auto
  mode: fec
