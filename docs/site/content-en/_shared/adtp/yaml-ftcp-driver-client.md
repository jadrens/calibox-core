type: adtp-ftcp-driver
config:
  driver-type: default                  # default | ebpf. Default: default
  # driver-iface: eth0                  # Default: found from the routes
  ebpf-object: built-in                 # Default: built-in
  enable-tfo: false                     # TCP Fast Open, needed on both ends. Default: false
  cipher: none                          # none | auto | auto-fast | other ciphers. Default: none
  # psk: '<PSK>'                        # 32 bytes in hex or Base64. Required unless cipher is none
  enable-zero-rtt: true                 # Send data in the first packet. Default: true
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
