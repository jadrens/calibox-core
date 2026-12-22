certs:
  - cert-file: ./certs/fullchain.pem     # 或 cert: [PEM 行]
    key-file: ./certs/key.pem            # 或 key: [PEM 行]
    # server-names: [a.example.org]      # 默认取自证书
# alpn: [h2, http/1.1]
# client-ca-file: ./certs/client-ca.pem  # 启用 mTLS；或 client-ca: [PEM 行]
