# happy-eyeballs:                           # Race the addresses of a domain
#   enable: true                            # false tries them one by one. Default: true
#   try-delay-ms: 250                       # Milliseconds between attempts, 10-5000. Default: 250
#   # enable-prioritize-ipv6: true          # Try IPv6 or IPv4 first. Default: follows dns.prefer
#   interleave: 1                           # Preferred addresses before one of the other family, 1-8. Default: 1
#   max-concurrent-try: 4                   # Attempts at the same time, 1-16. Default: 4
