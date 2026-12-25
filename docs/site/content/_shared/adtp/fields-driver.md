**`driver-type`**: `string`

用哪种内核驱动构造 Fake-TCP．可选值为 `default` 和 `ebpf`．默认为 `default`，由 calibox 选择：Linux 上即 `ebpf`，Windows 上见 [Windows 驱动](/docs/protocols/adtp/#windows-qu-dong)．仅用于 `ftcp-mode` 的 `driver`．

**`driver-iface` / `ebpf-object`**: `string`

驱动挂载的网卡与 eBPF 对象．可选．仅用于 `ftcp-mode` 的 `driver`．省略网卡时按路由探测，eBPF 对象默认为 `built-in`．

`ebpf`、`driver-iface` 和 `ebpf-object` 仅支持 Linux．
