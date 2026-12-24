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
  - name: REJECT  # Unique name. REJECT replaces the built-in one. Required
    type: reject  # Required. There are no other fields
```

Drops all TCP and UDP flows with the error `route rejected`. No other fields are accepted.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `reject`.
