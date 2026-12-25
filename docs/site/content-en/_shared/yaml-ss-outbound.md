outbounds:
  - name: upstream-ss                           # Unique name. Required
    type: ss                                    # ss | ss2022. Required
    server: ss.example.org                      # Domain or IP. Required
    port: 8388                                  # 1-65535. Required
    cipher: chacha20-ietf-poly1305              # See cipher below. Required
    password: '<password>'                      # A Base64 key for ss2022
    # user: alice                               # Instead of password, refers to the top-level users
    # enable-udp: true                          # Default: true
    # udp-over-tcp: false                       # false | true | 1 | 2 | { enabled, version }. Default: false (native ADTP datagrams when transport is adtp-*)
    # udp-over-tcp-version: 2                   # 1 | 2, with udp-over-tcp. Default: 2
    <!-- quote: yaml-dial -->
