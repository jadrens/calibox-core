---
title: DNS leaks on Windows
sidebar_position: 7.02
description: Why DNS queries can leak on Windows when only the system proxy is on, and how TUN prevents it.
---

# DNS leaks on Windows

With only the system proxy on, some apps still ask the DNS server of your network which address a domain has. Your router or internet provider can then see the domain, even if the connection itself goes through a proxy. TUN prevents this.

## Why the system proxy is not enough

The system proxy is a setting that apps can follow or ignore. It does not change how Windows looks up domains.

| App | Who looks up the domain |
| --- | --- |
| Uses the system proxy, such as most browsers | Usually the core: the app sends it the domain |
| Ignores the system proxy, such as many games and command-line tools | Windows, through the DNS server of your network |
| Uses the proxy but looks up the domain first | Windows, through the DNS server of your network |

## Why several network adapters matter

Windows can send the same DNS query through all network adapters at once. This is called smart multi-homed name resolution and is on by default. A VPN or TUN adapter with its own DNS server is therefore not enough: the same query also leaves through Wi-Fi or Ethernet.

### Turning the feature off is not enough

The group policy "Turn off smart multi-homed name resolution" (Computer Configuration > Administrative Templates > Network > DNS Client) does not limit DNS to one adapter. [According to Microsoft](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient#dns_smartmultihomednameresolution), Windows still sends DNS queries across all networks when it is enabled. With TUN, you do not need to change it.

## What TUN does

```yaml
dns:
  enable: true
  hijack-dns: true
proxy:
  tun:
    inbound: local-mixed      # a name from inbounds
    auto-route: true
```

With these options, the core:

1. Sets the DNS server of the TUN adapter, so that Windows sends queries to the core.
2. Adds Windows firewall (WFP) rules for port 53, over TCP and UDP. DNS is only allowed through the TUN adapter, to the computer itself, or from the core. Queries through other adapters are blocked.

Windows removes the rules when the core exits, also after a crash. In the desktop app, turning on TUN is enough unless the profile turns off `dns`, `hijack-dns` or `auto-route`.

## What can still be seen

- **Queries from the core.** Servers in [`ns`](/docs/config/dns/) may be asked directly, depending on [`dns-route`](/docs/config/dns/#dns-route). `proxy-ns` and `update-ns` are always asked directly. An encrypted server such as `https://` hides the domain from your network. See the [DNS process](/docs/config/dns/modes/).
- **Encrypted DNS of an app.** It does not use port 53, so these rules do not cover it. Your network does not see the domain, but the DNS server that the app chose does.
- **Local name lookups.** Windows can also ask other devices in the local network through LLMNR and NetBIOS. These do not use port 53 either.
- **Rules that could not be added.** The core then writes a warning to the log and continues without them.

## Check it

With TUN on, ask the DNS server of your network directly. Replace the address with that of your router:

```powershell
nslookup example.com 192.168.1.1
```

The query should time out. If you get an address, look in the core log:

| Log message | Meaning |
| --- | --- |
| `installed dynamic WFP port-53 SMHNR DNS leak guard` | The rules are active |
| `continuing without SMHNR port-53 leak guard`, `skipping WFP DNS leak guard` or `failed to add WFP DNS leak-guard filters` | The rules are missing |
