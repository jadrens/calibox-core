type: adtp-ftcp-tun
config:
  # tun-name: adtp0                     # 默认：自动选择
  # tun-ip: '100.127.250.1/30'          # 默认：空闲的 100.127.x.1/30
  enable-tfo: false                     # TCP Fast Open，两端都要开启．默认：false
  cipher: none                          # none | auto | auto-fast | 其他套件．默认：none
  # psk: '<PSK>'                        # 32 字节，十六进制或 Base64．cipher 不为 none 时必填
  enable-zero-rtt: true                 # 在首包中发送数据．默认：true
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
