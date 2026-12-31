---
title: Choose a setup
sidebar_position: 1
description: Which protocol fits your path and purpose, and what to prepare first.
---

# Choose a setup

If you are not sure, use [DirTLS with your own domain](/docs/guide/dirtls/). It suits most paths, a new connection takes only a few milliseconds longer than a direct one, and HTTPS traffic is not encrypted twice.

| Your situation | Recommended | Guide |
| --- | --- | --- |
| Everyday use, little packet loss | VLESS + REALITY + DirTLS with your own domain and certificate | [Deploy DirTLS](/docs/guide/dirtls/) |
| The exit server is slow to reach directly, or you need a fixed exit IP | A relay and an exit server | [Relay and exit](/docs/guide/relay/) |
| Websites must not notice a proxy from the difference between TCP and TLS latency | LFP + REALITY, or LFP + QUIC look on paths with loss | [LFP](/docs/guide/lfp/) |
| High packet loss, and speed and stability matter | FEC mode of ADTP, or tsubasa | [Paths with high loss](/docs/guide/lossy/) |
| Reach devices at home or at work | Tailscale | [Join a Tailscale network](/docs/guide/tailscale/) |

Then decide which traffic uses the proxy:

- [Routing](/docs/guide/routing/): keep some sites direct, block ads, and choose an exit by app or user.
- [Routing with Lua](/docs/guide/lua/): use a script for conditions that rules cannot express.

## How they differ

| | DirTLS | LFP + REALITY | ADTP (FEC) | tsubasa |
| --- | --- | --- | --- | --- |
| Outside | TCP, looks like TLS 1.3 | TCP, looks like TLS 1.3 | UDP, QUIC look or Fake-TCP | UDP, QUIC look or Fake-TCP |
| With packet loss | TCP resends and slows down | Both layers resend and slow down more | Repairs fill the gaps, hardly any slowdown | Repairs fill the gaps, hardly any slowdown |
| TCP latency that a website measures | Below the TLS latency | Same as the TLS latency | Below the TLS latency | Below the TLS latency |
| Networks that throttle UDP | Not affected | Not affected | Use `adtp-ftcp` | Use `faketcp` |
| Commercial use | Allowed | Allowed | Allowed | **Not allowed** |

Both ends must run Calibox. If only one does, use REALITY + Vision, which works with Xray. See the [VLESS outbound](/docs/config/outbounds/vless/).

## Prepare

1. A Linux server with a public IP address.
2. Calibox on both ends, from [Releases](https://github.com/jadrens/calibox-core/releases). For the server, `.deb` or `.rpm` is best, since they include a systemd service:

   ```sh
   sudo apt install ./calibox-core-*-linux-x86_64.deb   # Debian / Ubuntu
   sudo dnf install ./calibox-core-*-linux-x86_64.rpm   # Fedora / RHEL
   ```

3. The same version on both ends. ADTP does not connect otherwise.
4. Correct clocks on both ends. If they differ by more than a minute, REALITY and DirTLS treat the client as a stranger.

The client can also be the [Calibox](https://github.com/jadrens/calibox) app. Import the client config of a guide as a profile.

## Check and start

Every guide starts the server in the same way. Save the config as `/etc/calibox/config.yaml`, then:

```sh
sudo calibox-core --check -c /etc/calibox/config.yaml   # only checks the config
sudo systemctl enable --now calibox-core                # starts now and at every boot
sudo journalctl -u calibox-core -f                      # shows the log
```

After a change, reload with `sudo systemctl reload calibox-core`. If the new config has an error, the old one stays in use.

[calibox-panel](https://github.com/jadrens/calibox-panel) can also install and manage the core in the browser. It is a project of its own and downloads the core itself, so do not install the package from here as well.

Start the client and test it on the command line first:

```sh
calibox-core -c config.yaml
curl -x http://127.0.0.1:17897 https://www.cloudflare.com/cdn-cgi/trace
```

The `ip` in the output should be the address of the server.

The clients in these guides only open a proxy port at `127.0.0.1:17897`. Set it as the proxy of your browser or system. To capture all traffic of the computer, turn on [TUN](/docs/guide/routing/#capture-the-whole-computer).

> Note: Never publish keys, UUIDs or passwords, not even in screenshots or logs.
