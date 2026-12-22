certs:
  - cert-file: ./certs/fullchain.pem     # or cert: [PEM lines]
    key-file: ./certs/key.pem            # or key: [PEM lines]
    # server-names: [a.example.org]      # taken from the certificate by default
# alpn: [h2, http/1.1]
# client-ca-file: ./certs/client-ca.pem  # turns on mTLS; or client-ca: [PEM lines]
