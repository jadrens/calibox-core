type: adtp-ftcp-tls
config:
  psks: ['<PSK>']               # From openssl rand -hex 32, the same on both ends
  cipher: auto
  target: 'www.example.com:443' # TLS 1.3 website shown to strangers
  mode: fec
