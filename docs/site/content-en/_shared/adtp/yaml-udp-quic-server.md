type: adtp-udp-quic
config:
  psks: ['<PSK>']                       # 32 bytes in hex or Base64. Required
  cipher: auto                          # auto | auto-fast | other ciphers, but not none. Required
  # target: 'www.example.com:443'       # HTTP/3 website for strangers. Default: no answer
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
