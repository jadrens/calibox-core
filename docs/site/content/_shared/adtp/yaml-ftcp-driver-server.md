type: adtp-ftcp-driver
config:
  driver-type: default                  # default | ebpf．默认：default
  # driver-iface: eth0                  # 默认：按路由选择
  ebpf-object: built-in                 # 默认：built-in
  allow-udp-fallback: false             # 同时接受 adtp-udp．默认：false
  enable-tfo: false                     # TCP Fast Open，两端都要开启．默认：false
  cipher: none                          # none | auto | auto-fast | 其他套件．默认：none
  # psks: ['<PSK>']                     # 32 字节，十六进制或 Base64．cipher 不为 none 时必填
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
