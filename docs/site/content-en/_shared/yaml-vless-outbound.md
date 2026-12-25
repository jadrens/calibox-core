outbounds:
  - name: upstream-vless                        # Unique name. Required
    type: vless                                 # Required
    server: vless.example.org                   # Domain or IP. Required
    port: 443                                   # 1-65535. Required
    uuid: '<UUID>'                              # Required without user
    # user: alice                               # Instead of uuid, refers to the top-level users
    # encryption: none                          # none | mlkem768x25519plus string. Default: none
    # enable-udp: true                          # Default: true
    # xudp-reuse-mode: source                   # source | multi-session. Default: source
    # xudp-max-sessions: 16                     # Only with multi-session, 1-65535. Default: 16
    <!-- quote: yaml-dial -->
