no-sse-header: false                          # 不发送 Content-Type: text/event-stream．默认：false
sc-max-buffered-posts: 30                     # 每个会话缓存的乱序上传数．默认：30
sc-stream-up-server-secs: '20-80'             # 保活填充的间隔秒数．默认：20-80
h2-params:                                    # HTTP/2 参数
  max-concurrent-streams: 200                 # 默认：200
  max-read-frame-size: 16384                  # 字节，16384-16777215．默认：16384
  max-receive-buffer-per-connection: 1048576  # 字节．默认：1048576
  max-receive-buffer-per-stream: 1048576      # 字节．默认：1048576
  send-ping-timeout: 0                        # PING 的间隔秒数．默认：0，不发送
  ping-timeout: 20                            # 等待响应的秒数．默认：20
