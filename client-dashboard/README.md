# Calibox Client Dashboard

Web control dashboard tailored for [`calibox-core`](../README.md) (`calibox-webapi`).

## Features

- **Proxies**: Manage selector groups, latency tests, and per-node chain views.
- **Dialers**: Inspect and override per-outbound upstream dialer chains (`GET/PUT/DELETE /dialers/{name}`).
- **Rules**: Search and filter active routing rules (`GET /rules`).
- **Connections**: Live connection monitor with sniffed host, proxy chain, and close controls.
- **Users**: Global user traffic accounting, quota progress, and active session counts (`GET /users`).
- **Logs**: Real-time log stream with level filtering.
- **Config & DNS Debug**:
  - Live runtime patching (`mode`, `find-process`, `sniffing`, `unified-delay`)
  - Built-in DNS resolver debug query (`GET /dns/query`)
  - Read-only inspection of ports, DNS, and TUN state
  - Cache flush (`DNS` / `Fake-IP`), config reload, restart, and core/GEO/UI upgrades

## Development

```sh
bun install
bun start        # dev server at http://127.0.0.1:3000
bun run build    # production build to ./public (served by calibox-core at /ui/)
bun lint         # oxlint src
bun typecheck    # tsc --noEmit
bun format       # prettier --write
```

The [online demo](https://jadrens.github.io/calibox-core/client-dashboard/) is built with `bun run build:demo`. It answers API calls to `https://demo.invalid` in the browser with sample data from `src/demo`; any other backend is contacted normally. The normal build does not include this code.

To serve the built bundle directly from `calibox-core` at `GET /ui/`, point `api.ui` in your config to `./client-dashboard/public`:

```yaml
api:
  enable: true
  listen: '127.0.0.1:19090'
  ui: ./client-dashboard/public
```
