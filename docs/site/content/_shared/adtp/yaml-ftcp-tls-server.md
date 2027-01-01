type: adtp-ftcp-tls
config:
  psks: ['<PSK>']                       # 32 字节，十六进制或 Base64．必填
  cipher: auto                          # auto | auto-fast | 其他套件，不能为 none．必填
  target: 'www.example.com:443'         # 向陌生人展示的 TLS 1.3 网站，不能指向自身监听端口．与 http-target 二选一
  # http-target:                        # 代替 target：用自己的证书接待陌生人，反代 HTTP 网站
  #   dest: '127.0.0.1:8080'            # HTTP 网站，host:port、本地端口或 Unix 套接字．必填
  #   cert-file: /etc/ssl/cover.crt     # 证书链 PEM，也可用 cert 写内联 PEM 行．必填
  #   key-file: /etc/ssl/cover.key      # 私钥 PEM，也可用 key 写内联 PEM 行．必填
  #   host: www.example.org             # 改写请求的 Host．默认：访问者的 Host
  #   alpn: [h2, http/1.1]              # 只能是 h2 和 http/1.1．默认：[h2, http/1.1]
  ftcp-mode: auto                       # 服务端仅支持 Linux 的 raw（auto 会自动选 raw）．默认：auto
  tfo: false                            # TCP Fast Open（true / false / auto），两端都要开启．默认：false
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
