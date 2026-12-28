type: adtp-ftcp-tls
config:
  psks: ['<PSK>']                       # 32 bytes in hex or Base64. Required
  cipher: auto                          # auto | auto-fast | other ciphers, but not none. Required
  target: 'www.example.com:443'         # TLS 1.3 website for strangers; must not point back to the listener. Required
  ftcp-mode: auto                       # Servers support only Linux raw (auto selects raw). Default: auto
  <!-- quote: adtp/yaml-common -->
  <!-- quote: adtp/yaml-server -->
