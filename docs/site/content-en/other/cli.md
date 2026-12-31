---
title: Command Line
sidebar_position: 1
---

# Command Line

```sh
calibox-core [-c config.yaml] [-d workdir] [-ext-ctl addr] [--check] [--service] [--service-name name]
calibox-core convert [options] [input]
calibox-core add-nodes [options] <config> [links]
calibox-core keygen [sudoku|reality|wireguard] [options]
```

Without options, `calibox-core` runs in the foreground and reads `config.yaml` from the current directory. `convert` is described [below](#converting-a-configuration), `add-nodes` under [Adding Nodes](#adding-nodes), and `keygen` under [Generating Keys](#generating-keys).

## Options

| Option | Description |
| --- | --- |
| `-c`, `-f`, `--config <path>` | Configuration file. Default value is `config.yaml`. |
| `-d <dir>` | Working directory. It must already exist. |
| `-ext-ctl <addr>` | Address of the [WebAPI](/docs/other/webapi/). |
| `-t`, `--check` | Validate the configuration and exit. |
| `--service` | Run as a Windows Service via SCM (Windows only). |
| `--service-name <name>` | Service name used with `--service`. Default value is `calibox-core`. |
| `-v`, `-V`, `--version` | Print the version and exit. |
| `-h`, `--help` | Print the usage and exit. |

Write each option and its value as separate arguments. `--config=config.yaml` and combined short options are rejected.

| Exit code | Meaning |
| --- | --- |
| `0` | Normal stop, valid configuration with `--check`, or successful `convert` |
| `1` | Any error, such as an unknown option, an invalid configuration or a failed start |

### `-d`

Changes the working directory and overrides [`config.data-dir`](/docs/config/config/). Without `-c`, the configuration is `config.yaml` in this directory. A relative `-c` path is still resolved from the directory where the command was run.

### `-ext-ctl`

Enables the WebAPI and overrides `api.enable` and `api.listen`. The value is `IP:port`, or `:port` for `127.0.0.1`. Hostnames and port `0` are rejected. A non-loopback address requires `api.secret` in the configuration.

`-d` and `-ext-ctl` stay in effect after a reload or restart.

## Examples

```sh
# Run with a configuration file
calibox-core -c /etc/calibox/config.yaml

# Keep the configuration and data in one directory
calibox-core -d /etc/calibox

# Enable the WebAPI on 127.0.0.1:19090
calibox-core -c config.yaml -ext-ctl :19090
```

## Validating a Configuration

```sh
calibox-core --check -c config.yaml
```

A valid configuration prints `configuration valid` and exits with `0`. Otherwise the error is printed to stderr and the exit code is `1`:

```text
Error: invalid YAML configuration at line 2, column 9: config.mode: unknown variant `glob`, expected one of `rule`, `global`, `direct`
```

The check also tests the privileges that the configuration needs, so run it as the same user and with the same capabilities as the service. What happens if one is missing depends on [`on-unprivileged`](/docs/config/config/#config-on-unprivileged): with `error`, the check fails; with a fallback, the change is printed as a warning and the exit code stays `0`:

```text
Warnings (1 privilege degradation(s)):
  [WARN priv.port.remap] inbound:web: inbound 'web' remapped from privileged port 127.0.0.1:443 to 127.0.0.1:28443
```

> Note: `--check` does not open listening ports, so a port that is already in use is only reported at startup.

## Converting a Configuration

```sh
calibox-core convert -o config.yaml profile.json
```

Converts a Clash (Mihomo), Xray or sing-box configuration, or [share links](#adding-nodes) with one per line, detecting the format. The input is one file, or standard input if it is missing or `-`. The result is validated before it is written. An existing output file is replaced, and only its owner can read it.

| Option | Description |
| --- | --- |
| `--in-place` | Only update a calibox-core configuration to the current version, see below. Cannot be combined with other options. |
| `-o`, `--output <path>` | Write to a file instead of standard output. |
| `--from <format>` | `auto`, `clash`, `xray`, `sing-box` or `calibox`. Default: `auto`, which detects the format. |
| `--work-dir <dir>` | Where `RULE-SET` and `LUA` files are looked up. Without it these rules are left out. |
| `--vpn` | For unprivileged use behind an Android VPN: no ports below `1024` and no TPROXY. |
| `--no-defaults` | Do not add a missing controller, DNS servers or groups. |
| `--no-ipv6` | Turn off IPv6 in DNS. |
| `-h`, `--help` | Print the usage and exit. |

To update your own calibox-core configuration to the current [version](/docs/config/overview/), use `--in-place`:

```sh
calibox-core convert --in-place config.yaml
```

It only changes the format. Everything else, including comments and file permissions, stays, and the old file is kept as `config.yaml.v1`. If the result is not valid or that copy already exists, the file is not changed. Without `--in-place`, a calibox-core configuration is treated like a subscription, and local files and directories in the table below are removed.

Some parts of the input change in a conversion:

| Input | Result |
| --- | --- |
| VMess and Trojan nodes, gRPC transports, and other things the core does not support | Left out |
| WireGuard nodes with several `peers`, AmneziaWG | Left out |
| External plugin nodes (`tcp-plug-sip003` and any `plugin` other than built-in `obfs` or `v2ray-plugin`) | Left out, along with emptied groups and rules targeting removed nodes |
| REALITY without Vision, in Xray and sing-box files | Left out |
| A node whose upstream hop is left out | Left out too, not dialed directly |
| Local file and directory fields (`ca-file`, `cert-file`, `key-file`, `client-ca-file`, `client-cert-file`, `client-key-file`, `certificate_path`, DNS `?ca-file=`, non-`built-in` `ebpf-object`, `config.data-dir`, native `config.updates`, non-HTTPS Clash `geox-url`, `api.ui`, `mitm`, `capture`, `dns.cache.database`, `dns.hosts.use-system`, Tailscale `state-dir`, HY2 `masque`, REALITY Unix-socket targets and fallbacks, and native `RULE-SET` / `LUA` / `SUB-RULE` rules) | Stripped |
| TUN settings | Not converted |

Inline PEM certificates and keys (`ca`, `client-cert`, `client-key`, `certs[].cert` / `key`, and inline PEM values in `ws-plug-v2ray`), inline WireGuard and REALITY `private-key` / `public-key` fields, inline `dns.hosts.entries`, and `ebpf-object: built-in` are preserved. Running or validating a local configuration directly with `-c` or `--check` is unaffected, and a native YAML file without stripped entries keeps its comments unchanged when passed through `convert`.

What is left out or stripped is reported on stderr in `warning:` lines. If no supported node remains, nothing is written and the exit code is `1`.

## Adding Nodes

```sh
calibox-core add-nodes config.yaml links.txt
```

Adds the nodes of share links to a calibox-core or Clash configuration. Links are one per line, and standard input is read if the second file is missing or `-`. Supported are `vless://`, `hysteria2://`, `hy2://`, `tuic://`, `anytls://`, `ss://`, `naive+https://`, `naive+quic://`, `sudoku://`, `tsubasa://`, and `wireguard://`.

The nodes go to the end of the `select` group that the last rule points to, or of the first `select` group if that rule points to something else. The default choice of the group does not change. A node whose name is taken gets a number, such as `edge 2`.

> Note: the whole file is written anew, so **its comments are lost**. The order and values of its fields stay. An older calibox-core configuration is also updated to the current [version](/docs/config/overview/). An Xray or sing-box file becomes a Clash file.

| Option | Description |
| --- | --- |
| `-o`, `--output <path>` | Write to another file and leave the configuration as it is. |
| `--json` | Print the names of the nodes, their group, and warnings as JSON. |
| `-h`, `--help` | Print the usage and exit. |

Links that cannot be used are left out and reported on stderr in `warning:` lines. If no usable node is left or a node is not valid, the file is not changed and the exit code is `1`.

## Generating Keys

```sh
calibox-core keygen sudoku
calibox-core keygen sudoku --private-key - < user.key
```

Generates a [Sudoku](/docs/protocols/sudoku/) key pair and user credential (`private-key`, `public-key`, `credential`, and `uid`), or an X25519 key pair for `reality` or `wireguard`. Defaults to `sudoku` when the protocol name is omitted.

| Option | Description |
| --- | --- |
| `--private-key <key>` | Derive the public key and credential from an existing private key (`-` reads standard input). |
| `--json` | Print JSON output. |
| `-h`, `--help` | Print the usage and exit. |

## Signals

| Signal | Action |
| --- | --- |
| `SIGHUP` | Reload the configuration file (Unix only). If the new file is invalid, the error is logged and the current configuration stays in use. Ignored if the TUN device comes from the host system. |
| `PARAMCHANGE` | Reload the configuration file in Windows Service mode (`sc.exe control calibox-core paramchange`). |
| `SIGTERM`, `SIGINT` (`Ctrl+C`) | Shut down. On Windows this also handles `Ctrl+Break`, console close, logoff, and shutdown events. |

```sh
kill -HUP "$(pidof calibox-core)"
```

## Environment Variables

| Variable | Description |
| --- | --- |
| `RUST_LOG` | Log filter for terminal output, such as `debug` or `info,calibox=debug`. It is used instead of [`config.log-level`](/docs/config/config/). [`GET /logs`](/docs/other/webapi/streams/#get-logs) is not affected. |
| `CALIBOX_TUN_FD` | File descriptor of an open TUN device. It is used instead of [`file-descriptor`](/docs/config/tun/) and requires `proxy.tun`. |

To run `calibox-core` as a service, see the [systemd unit](/docs/other/architecture/#systemd-unit).
