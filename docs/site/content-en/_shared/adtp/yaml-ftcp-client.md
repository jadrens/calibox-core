type: adtp-ftcp
config:
  ftcp-mode: auto                       # auto | raw | driver | tun, or a list tried in order. Default: auto
  driver-type: default                  # default | ebpf. Default: default
  # driver-iface: eth0                  # Default: found from the routes
  ebpf-object: built-in                 # Default: built-in
  # tun-name: adtp0                     # Default: chosen automatically
  # tun-ip: '100.127.250.1/30'          # Default: a free 100.127.x.1/30
  tfo: false                            # TCP Fast Open (true / false / auto), needed on both ends. Default: false
  cipher: none                          # none | auto | auto-fast | other ciphers. Default: none
  # psk: '<PSK>'                        # 32 bytes in hex or Base64. Required unless cipher is none
  send-earlydata: true                  # Send data in the first packet. Default: true
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
