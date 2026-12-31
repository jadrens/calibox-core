---
title: Server Panel
sidebar_position: 1.5
description: A web panel on the server that edits the configuration, manages users, shows traffic and restarts the core.
---

# Server Panel

`calibox-panel` is a web panel for the server. It runs beside the core, so you can still use it when the core is stopped or does not start. The Linux packages contain it, but do not start it.

## Turn it on

```sh
sudo calibox-panel setup                    # only for the server itself
sudo calibox-panel setup -l 0.0.0.0:19191   # for all machines, with HTTPS
```

This creates a password and shows it once. It then starts the panel and the core, now and at every boot. If there is no `/etc/calibox/config.yaml`, it creates a first one that only listens on the server itself. An existing one stays as it is.

- **Only for the server itself**: run `ssh -L 19191:127.0.0.1:19191 <server>` on your computer, then open `http://127.0.0.1:19191`.
- **For all machines**: the panel makes its own certificate, so the browser warns the first time. Compare the SHA-256 fingerprint that the command shows, or set your own certificate in the panel settings. The firewall must allow the port.

If you forget the password, run `sudo calibox-panel password` on the server for a new one.

## Pages

| Page | Content |
| --- | --- |
| Overview | Starts, stops and restarts the core, now or at boot. Shows speed and warnings |
| Inbounds, Users | Forms to edit them. Client configurations, share links and QR codes |
| Traffic, Connections | Past traffic and present connections |
| Logs | The log of the core service, including why it did not start |
| Configuration | The YAML file itself |
| Panel | Address, port, certificate and password of the panel |

Traffic and connections come from the [web API](/docs/other/webapi/) of the core, so [`api`](/docs/config/api/) must be on. The browser never gets `api.secret`.

## Saving the configuration

The panel shows the differences and runs `calibox-core --check` before it saves. It keeps the old file as `config.yaml.bak`.

If you choose to restart at once, clients lose their connection for a moment. If the core does not start with the new configuration, for example because a port is in use, the panel restores the old file and starts the core again.

## Settings file

```yaml
# /etc/calibox/panel.yaml
listen: 127.0.0.1:19191
password: $argon2id$...                 # hash, change it with calibox-panel password
# cert: /etc/ssl/panel.crt              # certificate and key. Default: made by the panel, unless only this machine can reach it
# key: /etc/ssl/panel.key
core: /usr/bin/calibox-core
config: /etc/calibox/config.yaml
service: calibox-core.service
```

After editing it by hand, run `sudo systemctl restart calibox-panel`.

## Security

- The panel runs as root, and whoever signs in can change the whole configuration of the core. Keep the password safe.
- It always uses HTTPS on addresses that other machines can reach.
- One source can try 10 passwords in 5 minutes. A session lasts 7 days, or until the panel restarts or the password changes.
- A reverse proxy in front must pass on the original `Host` header and support WebSocket.
