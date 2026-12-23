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
  - name: REJECT
    type: reject
```

拒绝连接．TCP 和 UDP 都直接返回 `route rejected`．不接受任何私有字段或绑定字段．

**`name`**: `string`

节点名称．必填，不能重复．

**`type`**: `string`

必填，填写 `reject`．
