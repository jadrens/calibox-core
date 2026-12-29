---
title: Join a Tailscale network
sidebar_label: Tailscale
sidebar_position: 6
description: Reach devices at home or at work from anywhere, together with a proxy.
---

# Join a Tailscale network

[Tailscale](https://tailscale.com) connects your devices in a private network without public IP addresses or open ports on the router. Calibox joins it by itself, without the Tailscale app. Phones run only one VPN at a time, so this lets you use a proxy and Tailscale together.

Calibox can reach other devices, but they cannot reach it. So:

- **Devices you want to reach**, such as a NAS at home, run the official Tailscale client.
- **The computer or phone you carry** runs Calibox.

## 1. Prepare the devices to reach

Install [Tailscale](https://tailscale.com/download) on the NAS or home server and log in.

To reach devices without Tailscale in the same network, such as a printer or the router, let it offer a subnet route. Use the range of your home:

```sh
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-tailscale.conf
sudo sysctl -p /etc/sysctl.d/99-tailscale.conf
sudo tailscale up --advertise-routes=192.168.1.0/24
```

Then approve the route on the Machines page of the Tailscale admin console.

## 2. Configure Calibox

Create an auth key under Settings → Keys in the admin console and put it in the config:

```yaml
inbounds:
  - name: local
    type: mixed
    listen: '127.0.0.1:17897'

outbounds:
  - name: tailnet
    type: tailscale
    auth-key: '<auth key>'
    hostname: my-laptop                    # the name in the admin console

route:
  - DOMAIN-SUFFIX,ts.net,tailnet           # device names, such as nas.example.ts.net
  - DST-IP-CIDR,100.64.0.0/10,tailnet      # Tailscale addresses of devices
  - DST-IP-CIDR,192.168.1.0/24,tailnet     # the subnet route from above
  - MATCH,DIRECT
```

- Without `auth-key`, the first use writes a link to the log. Open it to log in.
- The login is stored in `tailscale/tailnet` under `data-dir`. Do not copy this folder to another device.
- If the network around you is `192.168.1.0/24` too, the third rule hides the devices next to you. It is best to give your home a less common range, such as `192.168.77.0/24`.

## 3. Test

```sh
curl -x socks5h://127.0.0.1:17897 http://nas.example.ts.net:5000/
```

The first connection takes a few seconds for the login. Programs that ignore proxy settings, such as SSH and remote desktop, need [TUN](/docs/guide/routing/#capture-the-whole-computer).

## Together with a proxy

Put the rules for Tailscale before those for the proxy:

```yaml
route:
  - DOMAIN-SUFFIX,ts.net,tailnet
  - DST-IP-CIDR,100.64.0.0/10,tailnet,no-resolve
  - DST-IP-CIDR,192.168.77.0/24,tailnet,no-resolve
  - DST-GEOIP,LAN,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - DST-GEOIP,CN,DIRECT
  - MATCH,my-server
```

`DST-GEOIP,LAN` covers every private address, so it must come after the rules for Tailscale.

## Browse through your home

Run `sudo tailscale set --advertise-exit-node` on a device at home, approve it in the admin console, and add `exit-node`:

```yaml
outbounds:
  - name: home
    type: tailscale
    auth-key: '<auth key>'
    exit-node: nas            # name of the device
```

Traffic that you send to `home` then reaches websites from the IP address of your home.

## Headscale

If you run your own control server, enter its address. `headscale preauthkeys create` creates the key:

```yaml
outbounds:
  - name: tailnet
    type: tailscale
    control-url: https://headscale.example.com
    auth-key: '<auth key>'
```

## Connection problems

- If two devices cannot connect directly, the traffic goes through a relay of Tailscale. It works, but more slowly.
- If the control server cannot be reached, add `dialer-proxy: my-server` to the outbound to log in through the proxy. All traffic then uses relays and never a direct connection.
- Everyone who can use this Calibox can reach your devices. If you share it, set access rules in the Tailscale admin console.

See the [Tailscale outbound](/docs/config/outbounds/tailscale/) for every option.
