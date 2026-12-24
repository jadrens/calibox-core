server-name: proxy.example.org              # SNI and name to verify. Default: server
disable-cert-verify: false                  # Accept any certificate. Default: false
# ca-file: ./certs/ca.pem                   # Replaces the built-in roots, or ca: [PEM lines]
# client-cert-file: ./certs/client.pem      # mTLS certificate, or client-cert: [PEM lines]
# client-key-file: ./certs/client.key       # Its private key, or client-key: [PEM lines]
# ech-config: '<Base64 ECHConfigList>'      # Encrypts the ClientHello. Default: none
