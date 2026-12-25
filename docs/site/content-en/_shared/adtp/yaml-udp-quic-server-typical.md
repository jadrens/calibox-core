type: adtp-udp-quic
config:
  psks: ['<PSK>']               # From openssl rand -hex 32, the same on both ends
  cipher: auto
  target: 'www.example.com:443' # Website shown to strangers
  mode: fec
