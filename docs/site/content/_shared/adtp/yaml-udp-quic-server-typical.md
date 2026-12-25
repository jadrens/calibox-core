type: adtp-udp-quic
config:
  psks: ['<PSK>']               # 由 openssl rand -hex 32 生成，两端一致
  cipher: auto
  target: 'www.example.com:443' # 向陌生人展示的网站
  mode: fec
