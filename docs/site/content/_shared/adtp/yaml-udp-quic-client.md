type: adtp-udp-quic
config:
  sni: www.example.com                  # 伪装的服务器名．必填
  psk: '<PSK>'                          # 32 字节，十六进制或 Base64．必填
  cipher: auto                          # auto | auto-fast | 其他套件，不能为 none．必填
  fingerprint: basic                    # 开场的写法：basic | cronet．默认：basic
  send-earlydata: false                 # 在首包中发送数据．默认：false
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-client -->
