type: adtp-ftcp-tls
config:
  psks: ['<PSK>']               # 由 openssl rand -hex 32 生成，两端一致
  cipher: auto
  target: 'www.example.com:443' # 向陌生人展示的 TLS 1.3 网站
  mode: fec
