type: adtp-ftcp-tls
config:
  sni: www.example.com                  # 伪装的服务器名．必填
  psk: '<PSK>'                          # 32 字节，十六进制或 Base64．必填
  cipher: auto                          # auto | auto-fast | 其他套件，不能为 none．必填
  ftcp-mode: auto                       # auto | raw | driver | tun，或按顺序尝试的数组．默认：auto
  driver-type: default                  # default | ebpf．默认：default
  # driver-iface: eth0                  # 默认：按路由选择
  ebpf-object: built-in                 # 默认：built-in
  # tun-name: adtp0                     # 默认：自动选择
  # tun-ip: '100.127.250.1/30'          # 默认：空闲的 100.127.x.1/30
  tfo: false                            # TCP Fast Open（true / false / auto），两端都要开启．默认：false
  fill-holes: false                     # 重发丢失的 TCP 段．默认：false
  send-earlydata: false                 # 在首包中发送数据．默认：false
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
