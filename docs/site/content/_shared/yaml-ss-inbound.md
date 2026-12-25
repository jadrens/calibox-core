inbounds:
  - name: local-ss                              # 名称，不能重复．必填
    type: ss                                    # ss | ss2022．必填
    listen: '127.0.0.1:17895'                   # IP:port 或列表．必填
    # interface-name: eth0                      # 绑定网卡．默认：不绑定
    cipher: aes-128-gcm                         # 见下文 cipher．必填
    password: '<password>'                      # ss2022 填写 Base64 密钥
    # user: alice                               # 代替 password，引用顶层 users
    # enable-udp: true                          # 原生 UDP 和 UoT．默认：true
