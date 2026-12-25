type: adtp-ftcp-raw
config:
  enable-tfo: false                     # TCP Fast Open, needed on both ends. Default: false
  cipher: none                          # none | auto | auto-fast | other ciphers. Default: none
  # psks: ['<PSK>']                     # 32 bytes in hex or Base64. Required unless cipher is none
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
