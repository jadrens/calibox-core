no-sse-header: false                          # Leave out Content-Type: text/event-stream. Default: false
sc-max-buffered-posts: 30                     # Out-of-order uploads per session. Default: 30
sc-stream-up-server-secs: '20-80'             # Seconds between keepalive padding. Default: 20-80
h2-params:                                    # HTTP/2 limits
  max-concurrent-streams: 200                 # Default: 200
  max-read-frame-size: 16384                  # Bytes, 16384-16777215. Default: 16384
  max-receive-buffer-per-connection: 1048576  # Bytes. Default: 1048576
  max-receive-buffer-per-stream: 1048576      # Bytes. Default: 1048576
  send-ping-timeout: 0                        # Seconds between PINGs. Default: 0, off
  ping-timeout: 20                            # Seconds to wait for the reply. Default: 20
