server-name: cover.example.org          # One of the server-names of the server. Required
public-key: '<X25519 public key>'       # Of the server. Required
short-id: '<short id>'                  # One of the short-ids of the server. Default: empty
# flow: xtls-rprx-vision-udp443         # Or xtls-rprx-vision, blocks UDP 443. Default: xtls-rprx-vision-udp443
# enable-x25519mlkem768: true           # Post-quantum key exchange. Default: true
# mldsa65-verify: '<ML-DSA-65 key>'     # Check the post-quantum signature. Default: none
# client-fingerprint: chrome            # The only value. Default: chrome
# client-ver: '26.3.27'                 # Checked by ver-limit of the server. Default: 26.3.27
# <!-- quote: yaml-vision-seed -->
# enable-tfo: false                     # TCP Fast Open, Linux and Android. Default: false
# tcp-congestion:                       # Default: these values with dirtls-reality-vision, else the OS setting
#   <!-- quote: yaml-tcp-congestion -->
