type: adtp-ftcp-tls
config:
  sni: www.example.com                  # Server name of the disguise. Required
  psk: '<PSK>'                          # 32 bytes in hex or Base64. Required
  cipher: auto                          # auto | auto-fast | other ciphers, but not none. Required
  ftcp-mode: auto                       # auto | raw | driver | tun, or a list tried in order. Default: auto
  driver-type: default                  # default | ebpf. Default: default
  # driver-iface: eth0                  # Default: found from the routes
  ebpf-object: built-in                 # Default: built-in
  # tun-name: adtp0                     # Default: chosen automatically
  # tun-ip: '100.127.250.1/30'          # Default: a free 100.127.x.1/30
  tfo: false                            # TCP Fast Open (true / false / auto), needed on both ends. Default: false
  fill-holes: false                     # send lost TCP segments again. Default: false
  send-earlydata: false                 # Send data in the first packet. Default: false
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
