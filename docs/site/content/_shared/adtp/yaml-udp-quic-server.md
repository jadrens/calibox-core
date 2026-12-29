type: adtp-udp-quic
config:
  psks: ['<PSK>']                       # 32 字节，十六进制或 Base64．必填
  cipher: auto                          # auto | auto-fast | 其他套件，不能为 none．必填
  # target: 'www.example.com:443'       # 向陌生人展示的 HTTP/3 网站，与 http-target 互斥．默认：不回应
  # http-target:                        # 代替 target：用自己的证书以 HTTP/3 接待陌生人，反代 HTTP 网站．默认：无
  #   dest: '127.0.0.1:8080'            # HTTP 网站，host:port、本地端口或 Unix 套接字．必填
  #   cert-file: /etc/ssl/cover.crt     # 证书链 PEM，也可用 cert 写内联 PEM 行．必填
  #   key-file: /etc/ssl/cover.key      # 私钥 PEM，也可用 key 写内联 PEM 行．必填
  #   host: www.example.org             # 改写请求的 Host．默认：访问者的 Host
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
