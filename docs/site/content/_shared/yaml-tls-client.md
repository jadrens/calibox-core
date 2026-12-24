server-name: proxy.example.org              # SNI，也用于校验证书．默认：server
disable-cert-verify: false                  # 接受任何证书．默认：false
# ca-file: ./certs/ca.pem                   # 代替内置根证书，或 ca: [PEM 行]
# client-cert-file: ./certs/client.pem      # mTLS 证书，或 client-cert: [PEM 行]
# client-key-file: ./certs/client.key       # 对应的私钥，或 client-key: [PEM 行]
# ech-config: '<Base64 ECHConfigList>'      # 加密 ClientHello．默认：无
