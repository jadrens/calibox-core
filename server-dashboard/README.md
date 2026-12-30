# Calibox Server Dashboard

Web panel for operating [`calibox-core`](../README.md) as a server on a VPS.

## Features

- **Overview**: Core version, uptime, live throughput, memory, active connections, totals, and startup warnings (`GET /warnings`).
- **Inbounds**: Guided forms for VLESS (including REALITY/X25519 keys over plain HTTP, TLS, WS, XHTTP, and ADTP), Hysteria 2, TUIC v5, AnyTLS, Shadowsocks / SS2022, Tsubasa, and LFP, plus validated YAML editing for all other protocols (NaiveProxy, Sudoku, HTTP, SOCKS5, ...) and advanced fields.
- **Users**: Global `users` management with CSPRNG credential generation, inbound membership bindings, and lifetime quota / usage inspection (`GET /users`).
- **Client Configuration**: Ready-to-use `calibox-core` `outbounds` YAML snippet, plus standard share URIs and SVG QR codes for protocols with established URI formats (`vless://`, `hysteria2://`, `tuic://`, `ss://`, `anytls://`, `naive+https://`, `sudoku://`, `tsubasa://`).
- **Traffic, Connections & Logs**: Per-user and per-inbound traffic history (`GET /stats/history`), live connections with close actions, and live log stream with level filtering.
- **Configuration**: Whole-file YAML editor with `--check` validation, unified diff preview before every save, and `409` revision conflict protection.

## Design

There is no separate panel database or backend process. The startup YAML configuration file remains the single source of truth:

- `server-dashboard` reads, checks, and atomically updates the file through `GET /config/file`, `POST /config/file/check`, and `PUT /config/file`.
- Structured edits use the `yaml` package's `Document` AST API so comments, key order, and unknown fields survive every change.
- Every modification previews a unified diff and validates with the core before saving.

## Enabling in `calibox-core`

Build the static bundle and point `api.ui` at `./server-dashboard/public`, with both `api.secret` and `api.manage: true` configured:

```yaml
version: 2
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: '<strong-random-secret>'
  manage: true
  ui: ./server-dashboard/public
```

Expose the API externally only behind an HTTPS reverse proxy or an SSH tunnel.

## Development

Requires [Bun](https://bun.sh/) 1.4+:

```sh
cd server-dashboard
bun install
bun start             # local dev server on http://127.0.0.1:3001
bun run typecheck     # tsc --noEmit
bun run lint          # oxlint src
bun run format:check  # prettier --check
bun run test:coverage # vitest + v8 lcov coverage
bun run build         # production bundle in ./public (served by calibox-core at /ui/)
bun run build:demo    # standalone demo bundle in ./dist-demo
```

The [online demo](https://jadrens.github.io/calibox-core/server-dashboard/) is built with `bun run build:demo`. It answers API calls to `https://demo.invalid` in the browser with synthetic sample data from `src/demo`; any other backend is contacted normally. The normal build does not include demo interception.
