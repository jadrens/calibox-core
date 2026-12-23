---
title: Command Line
sidebar_position: 1
---

# Command Line

```sh
calibox-core [-c config.yaml] [-d workdir] [-ext-ctl addr] [--check]
```

Without options, `calibox-core` runs in the foreground and reads `config.yaml` from the current directory.

## Options

| Option | Description |
| --- | --- |
| `-c`, `-f`, `--config <path>` | Configuration file. Default value is `config.yaml`. |
| `-d <dir>` | Working directory. It must already exist. |
| `-ext-ctl <addr>` | Address of the [WebAPI](/docs/other/webapi/). |
| `-t`, `--check` | Validate the configuration and exit. |
| `-v`, `-V`, `--version` | Print the version and exit. |
| `-h`, `--help` | Print the usage and exit. |

Write each option and its value as separate arguments. `--config=config.yaml` and combined short options are rejected.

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
Error: invalid YAML configuration at line 2, column 41: inbounds[0].listen: invalid socket address syntax
```

> Note: `--check` does not open listening ports, so a port that is already in use is only reported at startup.

## Converting a Configuration

```sh
calibox-core convert -o config.yaml profile.json
```

Converts a Clash (Mihomo), Xray or sing-box configuration, detecting the format. The input is a file, or standard input if it is missing or `-`. The result is validated before it is written, and an output file is readable only by its owner.

| Option | Description |
| --- | --- |
| `-o`, `--output <path>` | Write to a file instead of standard output. |
| `--from <format>` | `clash`, `xray`, `sing-box` or `calibox`. Detected by default. |
| `--work-dir <dir>` | Where `RULE-SET` and `LUA` files are looked up. Without it these rules are left out. |
| `--vpn` | For unprivileged use behind an Android VPN: no ports below `1024` and no TPROXY. |
| `--no-defaults` | Do not add a missing controller, DNS servers or groups. |
| `--no-ipv6` | Turn off IPv6 in DNS. |

Anything the core does not support is left out and reported on stderr as a `warning:` line, for example VMess, Trojan and TUIC nodes, gRPC transports, and REALITY without Vision. A node whose upstream hop is left out is left out too, rather than dialed directly. Automatic groups (`url-test`, `urltest`, balancers) become `select` groups. TUN settings are not converted.

## Signals

| Signal | Action |
| --- | --- |
| `SIGHUP` | Reload the configuration file (Unix only). If the new file is invalid, the error is logged and the current configuration stays in use. |
| `SIGTERM`, `SIGINT` (`Ctrl+C`) | Shut down. |

```sh
kill -HUP "$(pidof calibox-core)"
```

## Environment Variables

**`RUST_LOG`**

Log filter for terminal output, such as `debug` or `info,calibox=debug`. It overrides [`config.log-level`](/docs/config/config/).

To run `calibox-core` as a service, see the [systemd unit](/docs/other/architecture/#systemd-unit).
