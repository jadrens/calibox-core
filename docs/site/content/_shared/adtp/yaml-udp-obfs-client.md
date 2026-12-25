type: adtp-udp-obfs
config:
  obfs-password: '<password>'           # 4-4096 字节，两端一致．必填
  cipher: none                          # none | auto | auto-fast | 其他套件．默认：none
  # psk: '<PSK>'                        # 32 字节，十六进制或 Base64．cipher 不为 none 时必填
  enable-zero-rtt: true                 # 在首包中发送数据．默认：true
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
