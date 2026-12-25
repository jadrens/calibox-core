outbounds:
  - name: upstream-vless                        # 名称，不能重复．必填
    type: vless                                 # 必填
    server: vless.example.org                   # 域名或 IP．必填
    port: 443                                   # 1-65535．必填
    uuid: '<UUID>'                              # 没有 user 时必填
    # user: alice                               # 代替 uuid，引用顶层 users
    # encryption: none                          # none | mlkem768x25519plus 字符串．默认：none
    # enable-udp: true                          # 默认：true
    # xudp-reuse-mode: source                   # source | multi-session．默认：source
    # xudp-max-sessions: 16                     # 仅用于 multi-session，1-65535．默认：16
    <!-- quote: yaml-dial -->
