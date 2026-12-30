---
title: Routing
sidebar_position: 7
description: Start with a config that works, then choose the exit by website, app and user.
---

# Routing

`route` is checked from top to bottom, and the first rule that matches decides. The last rule must be `MATCH`, which takes all other connections.

## Start with this config

It connects directly to websites in China and uses the proxy for the rest. Replace `my-server` with your own outbound, as in [DirTLS](/docs/guide/dirtls/). For another country, change `cn` and `CN`, and choose DNS servers near you:

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

dns:
  enable: true
  ns:
    - 'https://dns.alidns.com/dns-query'
    - '223.5.5.5'                           # also resolves the name in the line above

outbounds:
  - name: my-server
    type: ss2022
    server: '<server address>'
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: '<password>'

groups:
  - name: proxy
    type: select
    proxies: [my-server, DIRECT]            # switch it in the dashboard

route:
  - 'DST-GEOIP,LAN,DIRECT,no-resolve'       # local network
  - 'GEOSITE,category-ads-all,REJECT'       # ads
  - 'GEOSITE,cn,DIRECT'                     # domains in China
  - 'DST-GEOIP,CN,DIRECT'                   # addresses in China
  - 'MATCH,proxy'                           # everything else
```

The first start downloads `geosite.dat` and `geoip.dat`.

## Order of the rules

This order avoids mistakes and is also faster:

1. What must be direct or blocked: local network and ads.
2. Websites and apps that you choose yourself.
3. Large categories: `GEOSITE,cn`.
4. Rules for IP addresses: `DST-GEOIP,CN`.
5. `MATCH`.

If the target is a domain, a rule for IP addresses has to resolve it first. With `no-resolve` it does not, and only matches connections whose target is an IP address already. Rules for addresses after those for domains save many DNS queries.

## By website

```yaml
route:
  - 'DOMAIN,api.example.org,DIRECT'               # only this domain
  - 'DOMAIN-SUFFIX,example.org,proxy'             # with all subdomains
  - 'DOMAIN-KEYWORD,tracker,REJECT'               # domains that contain this word
  - 'GEOSITE,netflix,streaming'                   # a ready list
```

See [v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) and [domain-list-community](https://github.com/v2fly/domain-list-community/tree/master/data) for the names of the lists.

Put a long list of your own in a file in `data-dir`. Its rules have no target:

```yaml
# <data-dir>/lists/work.yaml
payload:
  - 'DOMAIN-SUFFIX,example.com'
  - 'DOMAIN-SUFFIX,example.net'
```

```yaml
route:
  - 'RULE-SET,lists/work.yaml,DIRECT'
```

## By app

```yaml
route:
  - 'PROCESS-NAME,steam,DIRECT'                    # Linux
  - 'PROCESS-NAME,chrome.exe,proxy'                # Windows
  - 'PROCESS-NAME,com.android.chrome,proxy'        # the package name on Android
```

This only works for apps on the same device. A router does not know which app of another device sends the traffic. Use the address of the device there: `SRC-IP-CIDR,192.168.1.20/32,proxy`.

## By user

A server can give everyone a different exit:

```yaml
users:
  - name: alice
    uuid: '<UUID of alice>'
  - name: bob
    uuid: '<UUID of bob>'

inbounds:
  - name: vless-in
    type: vless
    listen: '0.0.0.0:443'
    users:
      - user: alice
      - user: bob
    # transport as in Deploy DirTLS

route:
  - 'IN-USER,alice,landing-us'
  - 'MATCH,DIRECT'
```

## Combine conditions

```yaml
route:
  - 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'    # no QUIC, so browsers use TCP
  - 'AND,((PROCESS-NAME,curl),(NOT,((DST-GEOIP,CN)))),proxy'
```

See [Routing with Lua](/docs/guide/lua/) for more complex decisions.

## Capture the whole computer

Programs that ignore the system proxy only reach Calibox with TUN:

```yaml
proxy:
  tun:
    inbound: local              # a name from inbounds above
    auto-route: true
```

- It needs administrator rights on Linux and Windows. In the Calibox app, just turn it on.
- Keep `dns.enable: true`. With Fake-IP, the default, rules see the domain and not only the address.
- Traffic in the local network does not enter TUN by default.

On a Linux router, `linux.auto-redirect: true` makes it faster. See [tun](/docs/config/tun/).

## See which rule matched

The [WebAPI](/docs/other/webapi/connections/) and the Connections page of the dashboard show the rule and the outbound of every connection.

| Symptom | Cause |
| --- | --- |
| Rules for domains do nothing, connections only show an address | The app resolved the domain itself. Turn on TUN and `dns`, or the [`sniffer`](/docs/config/sniffer/) |
| A rule never matches | A wider rule before it matches first |
| Nothing changes after editing a rule | Open connections keep their outbound. Restart the app |
| Local websites are slow | The DNS server returned a distant address. Use a nearby server in `ns` |

See [route](/docs/config/route/) for every type of rule.
