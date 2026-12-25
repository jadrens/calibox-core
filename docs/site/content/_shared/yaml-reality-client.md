server-name: cover.example.org          # 服务端 server-names 中的一项．必填
public-key: '<X25519 public key>'       # 服务端的公钥．必填
short-id: '<short id>'                  # 服务端 short-ids 中的一项．默认：空
# flow: xtls-rprx-vision-udp443         # 或 xtls-rprx-vision，拦截 UDP 443．默认：xtls-rprx-vision-udp443
# enable-x25519mlkem768: true           # 后量子密钥交换．默认：true
# mldsa65-verify: '<ML-DSA-65 key>'     # 校验后量子签名．默认：无
# client-fingerprint: chrome            # 唯一可用的值．默认：chrome
# client-ver: '26.3.27'                 # 供服务端的 ver-limit 检查．默认：26.3.27
# <!-- quote: yaml-vision-seed -->
# enable-tfo: false                     # TCP Fast Open，仅 Linux 和 Android．默认：false
# tcp-congestion:                       # 默认：dirtls-reality-vision 为以下值，否则为系统设置
#   <!-- quote: yaml-tcp-congestion -->
