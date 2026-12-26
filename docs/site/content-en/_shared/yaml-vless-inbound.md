inbounds:
  - name: local-vless                           # Unique name. Required
    type: vless                                 # Required
    listen: '0.0.0.0:443'                       # IP:port or a list. Required
    # interface-name: eth0                      # Bind to one interface. Default: not bound
    users:                                      # At least one
      - uuid: '<UUID>'                          # Must be unique
        # transconf-override:                   # For this user, only with REALITY. Default: none
        #   flow: xtls-rprx-vision              # Default: same as config
        #   ext: { vision-seed: { packets: 2 } }# Default: same as config
      # - user: alice                           # Or refer to the top-level users
    # decryption: none                          # none | mlkem768x25519plus string. Default: none
    # enable-udp: true                          # Default: true
