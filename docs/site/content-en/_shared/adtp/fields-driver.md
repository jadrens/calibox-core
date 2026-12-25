**`driver-type`**: `string`

The kernel driver that builds the Fake-TCP segments: `default` or `ebpf`. Defaults to `default`, which lets calibox choose: `ebpf` on Linux, and see [Windows driver](/docs/protocols/adtp/#windows-driver) for Windows. Only for the `driver` mode.

**`driver-iface` / `ebpf-object`**: `string`

The interface to attach to and the eBPF object to load. Optional. These options are only valid for the `driver` mode. If not specified, the interface is detected from the routes and the object is `built-in`.

`ebpf`, `driver-iface` and `ebpf-object` are only supported on Linux.
