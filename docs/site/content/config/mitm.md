---
title: mitm / 重写
sidebar_position: 12
---

# mitm / 重写

```yaml typical
mitm:
  enable: true
  hosts: ['api.example.org']                  # 需要解密的主机
  rewrites:
    - kind: request-header                    # 给请求添加一个头
      pattern: '^https://api\.example\.org/'
      action: add
      target: X-Debug
      value: Calibox
```

```yaml full
mitm:
  enable: true                                  # 解密 HTTPS 并重写请求．默认：false
  hosts: ['api.example.org', '*.example.net']   # 需要解密的主机．默认：[]
  # excluded-hosts: ['pin.example.net']         # 不解密的主机，优先于 hosts．默认：[]
  # persist: true                               # 保存通过 API 添加的主机和规则．默认：true
  # cert-db: ./mitm-certs.db                    # 保存自动生成的 CA．默认：<data-dir>/cert.db
  # ca-cert: ./mitm-ca.crt                      # 自备的 CA，取代 cert-db．需要 ca-key．默认：无
  # ca-key: ./mitm-ca.key                       # ca-cert 的私钥．默认：无
  # disable-cert-verify: false                  # 不校验服务器的证书．默认：false
  # max-body-size: 4194304                      # 可改写的正文上限，字节，1-67108864．默认：4194304
  # rewrites:                                   # 对象形式的重写规则．默认：[]
  #   - name: inject-debug-header               # 默认：无
  #     kind: request-header                    # url | request-header/response-header | request-body/response-body．必填
  #     pattern: '^https://api\.example\.org/'  # 匹配 URL 的正则表达式．必填
  #     action: add                             # 头部可用 add | replace | del，其他见下文．必填
  #     target: X-Debug                         # 头部名、重定向 URL 或要替换的文本．reject 不使用
  #     value: Calibox                          # 新的值．默认：空
  # rewrite-rules:                              # Surge、Loon 或 QX 语法的规则．默认：[]
  #   - '^https?://ads\.example\.org/.* - reject-dict'
  #   - 'http-response ^https?://api\.example\.org/ "flag":false "flag":true'
  # module-files: ['./debug.sgmodule']          # .sgmodule 或 .conf 文件．默认：[]
```

在本地解密 HTTPS，并重写 HTTP 和 HTTPS 的请求与响应．`mitm` 和 [capture](/docs/config/capture/) 都关闭时没有额外开销．

**`enable`**: `boolean`

是否启用 MITM．默认为 `false`．运行时可以通过 `PATCH /capture/status` 开关．

**`persist`**: `boolean`

是否将通过[接口](/docs/other/webapi/mitm/)添加的主机和规则保存到 `<data-dir>/mitm.db`．默认为 `true`．设为 `false` 时不使用已有的文件，新的主机和规则保留到 calibox 退出为止．自动生成的 CA 始终保存到 `cert-db`．

**`ca-cert` / `ca-key`**: `string`

CA 证书和私钥的路径．可选，两者必须同时配置．省略时自动生成有效期为 10 年的 ECDSA P-256 CA，保存到 `cert-db`．

**`cert-db`**: `string`

保存自动生成的 CA 及其私钥的 SQLite 文件路径．默认为 `<data-dir>/cert.db`．设置了 `ca-cert` 和 `ca-key` 时不使用．

叶证书有效期为 365 天，最多在内存中缓存 `512` 张．

**`hosts`**: `字符串列表`

需要解密的主机列表．默认为 `[]`．支持精确域名、`*.`、`*suffix`、`*` 和 IP．`*` 只能位于开头．以 `-` 开头的条目表示排除，如 `-pin.example.net`．

**`excluded-hosts`**: `字符串列表`

不解密的主机列表．默认为 `[]`．优先级高于 `hosts`．

**`disable-cert-verify`**: `boolean`

连接上游源站时是否跳过 TLS 证书校验．默认为 `false`．

**`max-body-size`**: `integer`

可改写的正文大小上限．默认为 `4194304`（4 MiB），取值范围为 `1–67108864`（64 MiB）．超出上限的正文原样转发．

**`rewrites`**: [`对象列表`](#mitm-rewrites)

结构化重写规则列表．默认为 `[]`．

**`rewrite-rules`**: `字符串列表`

单行重写规则列表，使用 Surge、Loon 或 QX 语法．默认为 `[]`．

**`module-files`**: `字符串列表`

外部模块文件的路径，支持 `.sgmodule` 和 `.conf`，每个文件不超过 4 MiB．默认为 `[]`．`[MITM]` 一节中的主机会加入 `hosts`．相对路径以 YAML 文件所在目录为基准．

## `mitm.rewrites`

```yaml
mitm:
  rewrites:
    - name: inject-debug-header
      kind: request-header
      pattern: '^https?://api\.example\.com/'
      action: add
      target: X-Debug
      value: Calibox
```

**`name`**: `string`

规则名称．可选．

**`kind`**: `string`

规则的作用对象．必填．可选值为 `url`、`request-header`、`response-header`、`request-body` 和 `response-body`．

**`pattern`**: `string`

匹配 URL 的正则表达式．必填．

**`action`**: `string`

命中后执行的动作．必填．可选值取决于 `kind`：

- `url`：`302` 和 `307` 重定向到 `target`．其余动作不访问服务器，直接应答：`reject` 返回 `403`；`reject-200`（空内容）、`reject-img`（1x1 GIF）、`reject-dict`（`{}`）和 `reject-array`（`[]`）返回 `200`．
- `*-header`：`add`、`replace` 和 `del`．
- `*-body`：`replace`．

**`target`**: `string`

头部名称、重定向 URL，或匹配正文中待替换文本的正则表达式．除 `reject` 类动作外必填．

**`value`**: `string`

头部的新值或替换文本．默认为空．

## 编码与超时

- 命中 `response-body` 规则时，`Accept-Encoding` 会缩减为 `gzip, x-gzip, deflate, identity`，去掉 `br` 和 `zstd`．
- 响应使用了不支持的编码时，内容原样转发，并输出告警，每 30s 最多一次．
- 以下限制不可配置：TLS 握手超时 `10s`，请求空闲超时 `60s`，等待响应头超时 `300s`，响应体空闲超时 `600s`，升级后半关闭超时 `30s`，头部大小上限 `64 KiB`．
