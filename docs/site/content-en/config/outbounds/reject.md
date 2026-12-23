---
title: Reject outbound
sidebar_label: Reject
sidebar_position: 15.02
description: Drops matching connections.
tag: outbounds
---

# Reject outbound

```yaml
outbounds:
  - name: REJECT
    type: reject
```

Drops all TCP and UDP flows with the error `route rejected`. Binding options and protocol-specific fields are not accepted.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `reject`.
