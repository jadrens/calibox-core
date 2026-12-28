type: adtp-ftcp-tls
config:
  psks: ['<PSK>']                       # 32 字节，十六进制或 Base64．必填
  cipher: auto                          # auto | auto-fast | 其他套件，不能为 none．必填
  target: 'www.example.com:443'         # 向陌生人展示的 TLS 1.3 网站，不能指向自身监听端口．必填
  ftcp-mode: auto                       # 服务端仅支持 Linux 的 raw（auto 会自动选 raw）．默认：auto
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
