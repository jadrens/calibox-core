inbounds:
  - name: local-ss                              # Unique name. Required
    type: ss                                    # ss | ss2022. Required
    listen: '127.0.0.1:17895'                   # IP:port or a list. Required
    # interface-name: eth0                      # Bind to one interface. Default: not bound
    cipher: aes-128-gcm                         # See cipher below. Required
    password: '<password>'                      # A Base64 key for ss2022
    # user: alice                               # Instead of password, refers to the top-level users
    # enable-udp: true                          # Native UDP and UoT. Default: true
