url: https://www.gstatic.com/generate_204   # Address to test. Default: as shown
interval: 300                               # Time between tests, in seconds or as 5m, 1h. Default: 300
timeout: 5000                               # Milliseconds, 1-60000. Default: 5000
# expected-status: '200-299'                # Accepted status codes. Default: any
max-failed-times: 5                         # Failures in a row until a node counts as down, 1-1000. Default: 5
enable-lazy: false                          # Do not test without traffic. Default: false
