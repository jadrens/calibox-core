outbounds:
  - name: upstream-ss                           # 名称，不能重复．必填
    type: ss                                    # ss | ss2022．必填
    server: ss.example.org                      # 域名或 IP．必填
    port: 8388                                  # 1-65535．必填
    cipher: chacha20-ietf-poly1305              # 见下文 cipher．必填
    password: '<password>'                      # ss2022 填写 Base64 密钥
    # user: alice                               # 代替 password，引用顶层 users
    # enable-udp: true                          # 默认：true
    # udp-over-tcp: false                       # false | true | 1 | 2 | { enabled, version }．默认：false（adtp-* 默认走原生 ADTP Datagram）
    # udp-over-tcp-version: 2                   # 1 | 2，与 udp-over-tcp 同用．默认：2
    <!-- quote: yaml-dial -->
