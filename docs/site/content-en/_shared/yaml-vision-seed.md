# vision-seed:                          # Vision padding. Default: like Xray
#   packets: 1                          # Packets to pad without inner TLS, 1-64. Required without scheme
#   regular-min: 0                      # Padding of data that is not TLS, 0-2048. Default: 0
#   regular-max: 256                    # Default: 256
#   # long-min: 0                       # Padding of TLS data, 0-2048. Default: fill up to 900-1400 bytes
#   # long-max: 512                     # Default: 512 with long-min
#   delay-min-ms: 0                     # Random delay before each packet, 0-100. Default: 0
#   delay-max-ms: 0                     # Default: 0
#   interval-ms: 0                      # Fixed delay between packets, 0-100. Default: 0
#   # scheme: ['0=128-256', 'stop=2']   # Size of single packets. Default: none
