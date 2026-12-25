**`driver-type`**: `string`

The kernel driver that builds the Fake-TCP segments: `default` or `ebpf`. Defaults to `default`, which lets calibox choose and is `ebpf` today. Only for `adtp-ftcp-driver`.

**`driver-iface` / `ebpf-object`**: `string`

The interface to attach to and the eBPF object to load. Optional. These options are only valid for `adtp-ftcp-driver`. If not specified, the interface is detected from the routes and the object is `built-in`.
