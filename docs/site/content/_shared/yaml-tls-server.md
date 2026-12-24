certs:                                      # 必填
  - cert-file: ./certs/fullchain.pem        # 证书链，或 cert: [PEM 行]
    key-file: ./certs/key.pem               # 私钥，或 key: [PEM 行]
    # server-names: [a.example.org]         # 该证书对应的域名．默认：从证书读取
# client-ca-file: ./certs/client-ca.pem     # 要求客户端证书（mTLS），或 client-ca: [PEM 行]
