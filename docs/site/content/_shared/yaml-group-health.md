url: https://www.gstatic.com/generate_204   # 测试地址．默认：同左
interval: 300                               # 测试间隔，秒数或 5m、1h．默认：300
timeout: 5000                               # 毫秒，1-60000．默认：5000
# expected-status: '200-299'                # 接受的状态码．默认：任意
max-failed-times: 5                         # 连续连接失败几次后视为不可用，1-1000．默认：5
enable-lazy: false                          # 没有流量时不测试．默认：false
