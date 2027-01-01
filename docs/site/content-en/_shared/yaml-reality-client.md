server-name: cover.example.org          # One of the server-names of the server. Required
public-key: '<X25519 public key>'       # Of the server. Required
short-id: '<short id>'                  # One of the short-ids of the server. Default: empty
flow: xtls-rprx-vision                  # Vision. xtls-rprx-vision-udp443 allows UDP 443. Default: no Vision
# x25519mlkem768: true                  # Post-quantum key exchange. Default: true
# mldsa65-verify: '<ML-DSA-65 key>'     # Check the post-quantum signature. Default: none
# client-fingerprint: chrome            # The only value. Default: chrome
# client-ver: '26.3.27'                 # Checked by ver-limit of the server. Default: 26.3.27
# tfo: false                            # TCP Fast Open (true / false / auto), Linux and Android. Default: false
# tcp-congestion:                       # Default: these values with DirTLS, else the OS setting
#   <!-- quote: yaml-tcp-congestion -->
# ext:                                  # Not in other implementations, needs Vision. Default: none
#   dirtls:
#     enable: false                     # Turn on DirTLS. Default: false
#     secret: '<DirTLS secret>'         # Same as on the server. Required with dirtls.enable
#     max-ech: 240                      # Largest ECH payload after splicing, in bytes. Default: 240
#     ech-overflow: reality-chrome      # What happens above it. reality-chrome | side-channel | ignore. Default: reality-chrome
#   <!-- quote: yaml-vision-seed -->
