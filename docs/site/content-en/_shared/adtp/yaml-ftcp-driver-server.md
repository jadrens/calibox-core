type: adtp-ftcp-driver
config:
  driver-type: default                  # default | ebpf. Default: default
  # driver-iface: eth0                  # Default: found from the routes
  ebpf-object: built-in                 # Default: built-in
  allow-udp-fallback: false             # Also accept adtp-udp. Default: false
  enable-tfo: false                     # TCP Fast Open, needed on both ends. Default: false
  cipher: none                          # none | auto | auto-fast | other ciphers. Default: none
  # psks: ['<PSK>']                     # 32 bytes in hex or Base64. Required unless cipher is none
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
