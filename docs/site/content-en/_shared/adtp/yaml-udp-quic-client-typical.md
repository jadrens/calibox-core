type: adtp-udp-quic
config:
  sni: www.example.com          # The same website as target on the server
  psk: '<PSK>'                  # From openssl rand -hex 32, the same on both ends
  cipher: auto
  mode: fec
