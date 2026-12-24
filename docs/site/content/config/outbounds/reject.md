---
title: Reject 出站
sidebar_label: Reject
sidebar_position: 15.02
description: 拒绝匹配的连接．
tag: outbounds
---

# Reject 出站

```yaml
outbounds:
  - name: REJECT  # 名称，不能重复，REJECT 覆盖内置节点．必填
    type: reject  # 必填，没有其他字段
```

拒绝连接．TCP 和 UDP 都直接返回 `route rejected`．不接受其他字段．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `reject`．
