type: adtp-ftcp-driver
config:
  driver-type: default                  # default | ebpf．默认：default
  # driver-iface: eth0                  # 默认：按路由选择
  ebpf-object: built-in                 # 默认：built-in
  enable-tfo: false                     # TCP Fast Open，两端都要开启．默认：false
  cipher: none                          # none | auto | auto-fast | 其他套件．默认：none
  # psk: '<PSK>'                        # 32 字节，十六进制或 Base64．cipher 不为 none 时必填
  enable-zero-rtt: true                 # 在首包中发送数据．默认：true
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
