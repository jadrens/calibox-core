type: adtp-udp-quic
config:
  sni: www.example.com                  # Server name of the disguise. Required
  psk: '<PSK>'                          # 32 bytes in hex or Base64. Required
  cipher: auto                          # auto | auto-fast | other ciphers, but not none. Required
  enable-zero-rtt: false                # Send data in the first packet. Default: false
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
