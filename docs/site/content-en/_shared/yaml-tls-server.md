certs:                                      # Required
  - cert-file: ./certs/fullchain.pem        # Certificate chain, or cert: [PEM lines]
    key-file: ./certs/key.pem               # Private key, or key: [PEM lines]
    # server-names: [a.example.org]         # Domains of this certificate. Default: read from it
# client-ca-file: ./certs/client-ca.pem     # Require client certificates (mTLS), or client-ca: [PEM lines]
