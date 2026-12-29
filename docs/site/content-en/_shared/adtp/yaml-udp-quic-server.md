type: adtp-udp-quic
config:
  psks: ['<PSK>']                       # 32 bytes in hex or Base64. Required
  cipher: auto                          # auto | auto-fast | other ciphers, but not none. Required
  # target: 'www.example.com:443'       # HTTP/3 website for strangers, or http-target. Default: no answer
  # http-target:                        # Instead of target: own certificate over HTTP/3, HTTP site behind it. Default: none
  #   dest: '127.0.0.1:8080'            # The HTTP site: host:port, local port, or Unix socket. Required
  #   cert-file: /etc/ssl/cover.crt     # Certificate chain PEM, or inline PEM lines in cert. Required
  #   key-file: /etc/ssl/cover.key      # Private key PEM, or inline PEM lines in key. Required
  #   host: www.example.org             # Host of every request. Default: the visitor's
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
