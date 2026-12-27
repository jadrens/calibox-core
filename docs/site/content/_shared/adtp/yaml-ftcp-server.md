type: adtp-ftcp
config:
  ftcp-mode: auto                       # auto | raw | driver | tun，或按顺序尝试的数组．默认：auto
  driver-type: default                  # default | ebpf．默认：default
  # driver-iface: eth0                  # 默认：按路由选择
  ebpf-object: built-in                 # 默认：built-in
  # allow-udp-fallback: false           # 兼收 adtp-udp，只能与 ftcp-mode: driver 一起使用．默认：false
  # tun-name: adtp0                     # 默认：自动选择
  # tun-ip: '100.127.250.1/30'          # 默认：空闲的 100.127.x.1/30
  tfo: false                            # TCP Fast Open（true / false / auto），两端都要开启．默认：false
  cipher: none                          # none | auto | auto-fast | 其他套件．默认：none
  # psks: ['<PSK>']                     # 32 字节，十六进制或 Base64．cipher 不为 none 时必填
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
