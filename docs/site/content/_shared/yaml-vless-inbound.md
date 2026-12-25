inbounds:
  - name: local-vless                           # 名称，不能重复．必填
    type: vless                                 # 必填
    listen: '0.0.0.0:443'                       # IP:port 或列表．必填
    # interface-name: eth0                      # 绑定网卡．默认：不绑定
    users:                                      # 至少一个
      - uuid: '<UUID>'                          # 不能重复
        # transconf-override:                   # 仅对该用户生效，仅用于 REALITY．默认：无
        #   flow: xtls-rprx-vision              # 默认：同 config
        #   vision-seed: { packets: 2 }         # 默认：同 config
      # - user: alice                           # 或引用顶层 users
    # decryption: none                          # none | mlkem768x25519plus 字符串．默认：none
    # enable-udp: true                          # 默认：true
