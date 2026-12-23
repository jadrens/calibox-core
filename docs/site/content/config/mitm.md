---
title: mitm / 重写
sidebar_position: 12
---

# mitm / 重写

```yaml
mitm:
  enable: false
  persist: true
  ca-cert: ./mitm-ca.crt
  ca-key: ./mitm-ca.key
  cert-db: ./mitm-certs.db
  hosts: ['api.example.com', '*.debug.example.org']
  excluded-hosts: ['pin.debug.example.org']
  skip-cert-verify: false
  max-body-size: 4194304
  rewrites:
    - name: inject-debug-header
      kind: request-header
      pattern: '^https?://api\.example\.com/'
      action: add
      target: X-Debug
      value: Calibox
  rewrite-rules:
    - '^https?://ads\.example\.com/.* - reject-dict'
    - 'http-response ^https?://api\.example\.com/ "flag":false "flag":true'
  module-files: []
```

在本地解密 HTTPS，并重写 HTTP(S) 报文．MITM 与 [capture / 抓包](/docs/config/capture/) 都关闭时，TCP 仍走零拷贝直通．

**`enable`**: `boolean`

是否启用 MITM．默认为 `false`．运行时可以通过 `PATCH /capture/status` 开关．

**`persist`**: `boolean`

是否将通过[接口](/docs/other/webapi/mitm/)添加的主机和规则保存到 `<data-dir>/mitm.db`．默认为 `true`．设为 `false` 时不使用已有的文件，新的主机和规则保留到 calibox 退出为止．自动生成的 CA 始终保存到 `cert-db`．

**`ca-cert` / `ca-key`**: `string`

CA 证书和私钥的路径．可选，两者必须同时配置．省略时在 `data-dir` 下自动生成有效期为 10 年的 ECDSA P-256 CA，文件权限为 `0600`．

**`cert-db`**: `string`

保存自动生成的 CA 及其私钥的 SQLite 文件路径．默认为 `<data-dir>/cert.db`．设置了 `ca-cert` 和 `ca-key` 时不使用．

叶证书有效期为 365 天，最多在内存中缓存 `512` 张．

**`hosts`**: `字符串列表`

需要解密的主机列表．默认为 `[]`．支持精确域名、`*.`、`*suffix`、`*` 和 IP．通配符不能出现在中间，例如 `a*.example.com`．

**`excluded-hosts`**: `字符串列表`

不解密的主机列表．默认为 `[]`．优先级高于 `hosts`．

**`skip-cert-verify`**: `boolean`

连接上游源站时是否跳过 TLS 证书校验．默认为 `false`．

**`max-body-size`**: `integer`

可改写的正文大小上限．默认为 `4194304`（4 MiB），取值范围为 `1 to 64 MiB`．超出上限的正文直接流式转发，不改写．

**`rewrites`**: [`对象列表`](#mitm-rewrites)

结构化重写规则列表．默认为 `[]`．

**`rewrite-rules`**: `字符串列表`

单行重写规则列表，使用 Surge、Loon 或 QX 语法．默认为 `[]`．

**`module-files`**: `字符串列表`

外部模块文件的路径列表，支持 `.sgmodule` 和 `.conf`．默认为 `[]`．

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

- `url`：`302`、`307`、`reject`、`reject-200`、`reject-img`、`reject-dict` 和 `reject-array`．
- `*-header`：`add`、`replace` 和 `del`．
- `*-body`：`replace`．

**`target`**: `string`

目标头名、重定向 URL 或正文搜索正则．可选．

**`value`**: `string`

写入的值或替换文本．可选．

## 编码与超时

- 命中 `response-body` 规则时，`Accept-Encoding` 会缩减为 `gzip, x-gzip, deflate, identity`，去掉 `br` 和 `zstd`．
- 响应使用了不支持的编码时，内容原样转发，并输出告警，每 30s 最多一次．
- 以下限制不可配置：TLS 握手超时 `10s`，请求空闲超时 `60s`，等待响应头超时 `300s`，响应体空闲超时 `600s`，升级后半关闭超时 `30s`，头部大小上限 `64 KiB`．
