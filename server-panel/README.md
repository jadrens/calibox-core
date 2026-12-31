# calibox-panel

Web panel that manages [`calibox-core`](../README.md) on a server. It is a daemon of its own, so it still answers when the core is stopped. The Linux packages contain it.

```sh
sudo calibox-panel setup                      # only this machine, for example through an SSH tunnel
sudo calibox-panel setup -l 0.0.0.0:19191     # all machines, with HTTPS
```

`setup` creates `/etc/calibox/panel.yaml`, prints the password once, and starts both services. See the [documentation](https://jadrens.github.io/calibox-core/en/docs/other/server-panel/).

## Structure

| Path | Content |
| --- | --- |
| `src/` | The daemon: sessions, configuration file, systemd, and a proxy to the web API of the core |
| `web/` | The pages. `build.rs` puts `web/public` into the program |

This directory is a Cargo workspace of its own. It does not use crates of the core, and only talks to it through `calibox-core --check`, `systemctl`, `journalctl` and its web API. The browser never gets the secret of that API.

| Request | Purpose |
| --- | --- |
| `POST /api/login`, `POST /api/logout` | Session cookie |
| `GET /api/status`, `POST /api/service` | State of the core. Start, stop, restart, enable, disable |
| `GET /api/logs` | Journal of the service |
| `GET`, `PUT /api/config`, `POST /api/config/check` | Configuration of the core |
| `GET`, `PUT /api/settings` | Address, certificate and password of the panel |
| `/core/*` | Web API of the core |

All of them except the login need the session. Requests that change something also need the header `X-Calibox-Panel`, which other sites cannot send.

## Development

Requires Rust and [Bun](https://bun.sh/) 1.4+:

```sh
cd server-panel/web
bun install
bun run build         # pages in ./public
bun run build:demo    # pages with sample data in ./dist-demo
bun run typecheck && bun run lint && bun run format:check && bun run test
cd ..
cargo test
cargo run -- -c panel.yaml
```
