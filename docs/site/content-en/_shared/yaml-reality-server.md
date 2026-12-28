server-names: [cover.example.org]       # SNIs of the target, or server-name for one. Required
target: 'cover.example.org:443'         # Website shown to others. Or ext.http-target
private-key: '<X25519 private key>'     # Required
short-ids: ['<short id>']               # Or short-id for one. Default: one empty ID
flow: xtls-rprx-vision                  # Vision, the only value. Default: no Vision
# mldsa65-seed: '<ML-DSA-65 seed>'      # Post-quantum signature. Default: none
# max-time-diff: 60000                  # Allowed clock difference in ms, 0 is no limit. Default: 60000
# ver-limit:                            # Client versions to accept. Default: all
#   enable: true                        # Default: true
#   min: '1.8.0'                        # Default: no limit
#   max: '26.3.27'                      # Default: no limit
# xver: 0                               # PROXY protocol to target or the http-target site: 0 | 1 | 2. Default: 0
# fallbacks:                            # Other targets for matching connections. Default: []
#   - dest: '127.0.0.1:8443'            # Like target. Required
#     name: cover.example.org           # SNI. Default: any
#     alpn: h2                          # Default: any
#     path: /                           # Start of the HTTP path. Default: any
#     xver: 0                           # 0 | 1 | 2. Default: 0
#     rxcap:                            # Limit for data from the visitor. Default: none
#       after: 64 KiB                   # Not limited up to here. Default: 0
#       rate: 1 MiB/s                   # Default: no limit
#       burst-rate: 2 MiB/s             # Default: same as rate
#     txcap: { rate: 16 Mbps }          # Limit for data to the visitor. Default: none
# tfo: false                            # TCP Fast Open (true / false / auto), Linux and Android. Default: false
# tcp-congestion:                       # Default: these values with DirTLS, else the OS setting
#   <!-- quote: yaml-tcp-congestion -->
# ext:                                  # Not in other implementations. Default: none
#   dirtls:
#     enable: false                     # Turn on DirTLS. Default: false
#     secret: '<DirTLS secret>'         # Same as in the client. Required with dirtls.enable
#   <!-- quote: yaml-vision-seed -->
#   http-target:                        # Instead of target: own certificate, HTTP site behind it. Default: none
#     dest: '127.0.0.1:8080'            # The HTTP site, written like target. Required
#     cert-file: /etc/ssl/cover.crt     # Certificate chain PEM, or inline PEM lines in cert. Required
#     key-file: /etc/ssl/cover.key      # Private key PEM, or inline PEM lines in key. Required
#     host: www.example.org             # Host of every request. Default: the visitor's
#     alpn: [h2, http/1.1]              # Only h2 and http/1.1. Default: [h2, http/1.1]
