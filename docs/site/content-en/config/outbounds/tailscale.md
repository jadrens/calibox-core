---
title: Tailscale outbound
sidebar_label: Tailscale
sidebar_position: 15.095
description: Joins a Tailscale or Headscale network without a network interface.
tag: outbounds
---

# Tailscale outbound

```yaml typical
outbounds:
  - name: tailnet
    type: tailscale
    auth-key: '<auth key>'

route:
  - DOMAIN-SUFFIX,ts.net,tailnet        # MagicDNS names
  - DST-IP-CIDR,100.64.0.0/10,tailnet   # IPv4 addresses of the devices
  - MATCH,DIRECT
```

```yaml full
outbounds:
  - name: tailnet                                      # Unique name. Required
    type: tailscale                                    # Required
    auth-key: '<auth key>'                             # Default: log in with the web address in the log
    # hostname: calibox                                # Name of this device. Default: calibox
    # control-url: https://controlplane.tailscale.com  # Set it for Headscale. Default: the server of Tailscale
    # state-dir: ./tailscale/tailnet                   # Keys of this device. Default: tailscale/<name> in data-dir
    # exit-node: home-server                           # Name | IP | auto:any. Default: none
    # enable-accept-routes: true                       # Use the subnet routes of other devices. Default: true
    # enable-ephemeral: false                          # Delete this device soon after it goes offline. Default: false
    # dns: ['tls://198.51.100.53']                     # For domains outside the tailnet. Default: see dns below
    # ca-file: ./certs/ca.pem                          # CA besides the built-in roots, for Headscale. Default: none
    # enable-udp: true                                 # Default: true

    <!-- quote: yaml-dial -->

route:
  - DOMAIN-SUFFIX,ts.net,tailnet             # MagicDNS names
  - DST-IP-CIDR,100.64.0.0/10,tailnet        # IPv4 addresses of the devices
  - DST-IP-CIDR,fd7a:115c:a1e0::/48,tailnet  # IPv6 addresses of the devices
  - MATCH,DIRECT                             # Everything else
```

Joins a network of [Tailscale](https://tailscale.com) or [Headscale](https://headscale.net) as a device of its own. It has its own TCP/IP stack, so it needs no root, network interface or system route, and the Tailscale app does not have to be installed.

| Feature | Supported |
| --- | --- |
| TCP and UDP to devices, IPv4 and IPv6 | Yes |
| MagicDNS names, such as `home` or `home.example.ts.net` | Yes |
| Subnet routes of other devices | Yes |
| Exit nodes | Yes, except Mullvad exit nodes |
| Direct connections and relays (DERP) | Yes |
| Login with an auth key or in the browser | Yes |
| Connections from other devices to this one | No |
| Being an exit node or subnet router | No |
| Ping | Yes |
| Tailnet Lock | No. The signatures of other devices are not checked, and this device must be signed by hand |
| Peer relays | No, DERP is used instead |

The core logs in when the outbound is used for the first time, which takes some seconds. An address that no device leads to is an error; the connection is not sent out directly instead. So only route the tailnet to this outbound, or set `exit-node`.

> Warning: Anyone who can use this outbound can reach your tailnet. Limit it with the access rules of the tailnet if you share the proxy with others.

**`name`**: `string`

The name of the node. Required. It must be unique.

**`type`**: `string`

Required. Must be `tailscale`.

**`auth-key`**: `string`

The key that adds this device to the tailnet, from the Tailscale admin console or `headscale preauthkeys create`. Optional.

- Without it, the core writes a web address to the log as a warning. Open it to log in. Until then, connections fail with an error that has the same address.
- The key is only used when the device is not logged in. It is not needed any more after that, unless the login expires or the device is deleted.

**`hostname`**: `string`

The name of this device in the tailnet. Default value is `calibox`. Accepts up to `63` letters, digits and hyphens.

**`control-url`**: `string`

The address of the control server. Default value is `https://controlplane.tailscale.com`. Set it to use Headscale. Only use `http://` in a network that you trust, because another server could then pose as yours.

**`state-dir`**: `string`

The folder for the keys of this device, relative to the config file. Default value is `tailscale/<name>` in [`data-dir`](/docs/config/config/).

- Keep it private: whoever has `tailscale.json` can act as this device.
- If it is deleted, or `control-url` changes, the device logs in again as a new one.
- Every Tailscale outbound needs a folder of its own. Do not use a copy on two computers at once.

**`exit-node`**: `string`

The device through which addresses outside the tailnet are reached. Optional. Without it, such addresses are an error.

- Accepts the name of the device, its full name, its IP, or `auto:any`. The last one uses an exit node that is online, and prefers one whose relay is near.
- The device must offer itself as an exit node, and an admin must have approved it.

**`enable-accept-routes`**: `boolean`

Whether to use the subnet routes that other devices offer, such as `192.168.1.0/24`. Default value is `true`. This changes nothing on your system. Which connections come here is decided by [`route`](/docs/config/route/).

**`enable-ephemeral`**: `boolean`

Whether the server should delete this device soon after it goes offline. Default value is `false`. Headscale ignores this option. Create the key there with `headscale preauthkeys create --ephemeral` instead.

**`dns`**: `list of strings`

The DNS servers to ask when this outbound receives a domain that does not belong to the tailnet. Optional. The syntax is that of the [WireGuard outbound](/docs/config/outbounds/wireguard/).

A domain is resolved by the first of these that applies:

1. The names of devices and the DNS records of the tailnet
2. The servers that the tailnet has set for the domain (split DNS)
3. `dns`
4. The global nameservers of the tailnet
5. `dns.proxy-ns` of the core

Servers for steps 2 to 4 are reached through the tailnet if a device or `exit-node` leads to them, and directly otherwise.

The core has to send the domain and not an IP to this outbound for this. That is the case with `fake-ip`, except for domains in `fake-ip-filter`. With `redir-host`, add [`ts://<name>`](/docs/config/dns/#ts) to `dns.ns`, so that clients get the real addresses of the devices.

**`ca-file`**: `string`

A PEM file with an additional CA for `control-url` and its relays, relative to the config file. Optional. Only needed if Headscale uses a certificate of a private CA.

**`enable-udp`**: `boolean`

Whether to enable UDP. Default value is `true`. With `false`, it does not carry pings either.

**`interface-name`**: `string`

The interface to bind to with `SO_BINDTODEVICE`. The name must be `1–15` bytes long. Optional. Requires `CAP_NET_RAW`.

**`bind-address`**: `string` | `list of strings`

The local address to bind to. Accepts one unicast IP or `[ipv4, ipv6]`. Optional.

When only one address family is configured, targets of the other family fail with `AddrNotAvailable`.

**`routing-mark`**: `integer`

The `SO_MARK` of this outbound, which overrides the process-level mark. Optional. The valid range is `1–2147483647`.

**`dialer-proxy`**: `string`

The upstream outbound or `dialer` group used to reach the control server and the relays. Optional. `null` is not allowed. See [groups](/docs/config/group/#dialer-proxy-allowed-dialer-group).

All traffic then takes relays over TCP and there are no direct connections, so the upstream does not have to support UDP.

**`allowed-dialer-group`**: `list of strings`

The `dialer` groups that `PUT /dialers/{name}` may select for this outbound. If not specified, all `dialer` groups are allowed. `[]` forbids runtime overrides, and `null` is not allowed.
