type: adtp-ftcp-tls
config:
  psks: ['<PSK>']                       # 32 bytes in hex or Base64. Required
  cipher: auto                          # auto | auto-fast | other ciphers, but not none. Required
  target: 'www.example.com:443'         # TLS 1.3 website for strangers; must not point back to the listener. Or http-target
  # http-target:                        # Instead of target: own certificate, HTTP site behind it
  #   dest: '127.0.0.1:8080'            # The HTTP site: host:port, local port, or Unix socket. Required
  #   cert-file: /etc/ssl/cover.crt     # Certificate chain PEM, or inline PEM lines in cert. Required
  #   key-file: /etc/ssl/cover.key      # Private key PEM, or inline PEM lines in key. Required
  #   host: www.example.org             # Host of every request. Default: the visitor's
  #   alpn: [h2, http/1.1]              # Only h2 and http/1.1. Default: [h2, http/1.1]
  ftcp-mode: auto                       # Servers support only Linux raw (auto selects raw). Default: auto
  tfo: false                            # TCP Fast Open (true / false / auto), needed on both ends. Default: false
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
