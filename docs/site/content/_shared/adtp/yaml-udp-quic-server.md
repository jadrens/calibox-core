type: adtp-udp-quic
config:
  psks: ['<PSK>']                       # 32 字节，十六进制或 Base64．必填
  cipher: auto                          # auto | auto-fast | 其他套件，不能为 none．必填
  # target: 'www.example.com:443'       # 向陌生人展示的 HTTP/3 网站．默认：不回应
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
