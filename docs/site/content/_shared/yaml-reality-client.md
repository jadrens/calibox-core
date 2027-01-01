server-name: cover.example.org          # 服务端 server-names 中的一项．必填
public-key: '<X25519 public key>'       # 服务端的公钥．必填
short-id: '<short id>'                  # 服务端 short-ids 中的一项．默认：空
flow: xtls-rprx-vision                  # Vision．xtls-rprx-vision-udp443 放行 UDP 443．默认：不使用 Vision
# x25519mlkem768: true                  # 后量子密钥交换．默认：true
# mldsa65-verify: '<ML-DSA-65 key>'     # 校验后量子签名．默认：无
# client-fingerprint: chrome            # 唯一可用的值．默认：chrome
# client-ver: '26.3.27'                 # 供服务端的 ver-limit 检查．默认：26.3.27
# tfo: false                            # TCP Fast Open（true / false / auto），仅 Linux 和 Android．默认：false
# tcp-congestion:                       # 默认：使用 DirTLS 时为以下值，否则为系统设置
#   <!-- quote: yaml-tcp-congestion -->
# ext:                                  # 其他实现不支持的参数，需要 Vision．默认：无
#   dirtls:
#     enable: false                     # 启用 DirTLS．默认：false
#     secret: '<DirTLS secret>'         # 与服务端相同．启用 DirTLS 时必填
#     max-ech: 240                      # 拼接后 ECH 载荷的最大字节数．默认：240
#     ech-overflow: reality-chrome      # 超过时的处理．reality-chrome | side-channel | ignore．默认：reality-chrome
#   <!-- quote: yaml-vision-seed -->
