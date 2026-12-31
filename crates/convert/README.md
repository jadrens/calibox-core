# calibox-convert

Converts Clash (Mihomo), Xray and sing-box configurations to calibox-core configurations.

The crate is text in, text out. It uses no async runtime, platform API or other calibox crate, so it can be embedded anywhere Rust runs.

```rust
let converted = calibox_convert::convert(&text, None, &Default::default())?;
std::fs::write("config.yaml", converted.to_yaml())?;
for warning in &converted.warnings {
    eprintln!("{warning}");
}
```

`Conversion::warnings` lists what calibox-core cannot express. The result is not validated here; pass it to `calibox_config::Config::parse`, or use `calibox-core convert`, which does.

## Structure

```text
Xray     ── xray.rs ────┐
sing-box ── singbox.rs ─┴─ builder.rs ──▶ Clash profile ── clash.rs ──▶ calibox-core
Clash    ───────────────────────────────▶
```

Xray and sing-box are first translated to a Clash profile. Defaults, pruning and VPN restrictions exist once, in `clash.rs`, and profile overrides of the Android app apply to every format in the Clash form. `rule.rs` holds the route conditions, `json.rs` and `yaml.rs` the parsers.

`links.rs` reads share links such as `vless://` into Clash proxies.

To add a format, write a `to_clash` function that fills a `Builder`, then add it to `Format`.

## Users

- `calibox-core convert` (`src/convert_cli.rs`)
- `calibox-core add-nodes` (`src/add_nodes_cli.rs`)
- Profile preparation in the Android app and daemon (`src/android_bridge.rs`)
