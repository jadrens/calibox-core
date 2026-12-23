use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value};

use crate::{Config, Inbound, users, validate::validate_interface_name};

fn relative_paths(base: &Path, options: &mut Map<String, Value>, keys: &[&str]) -> Result<()> {
    for key in keys {
        if let Some(Value::String(path)) = options.get_mut(*key) {
            if path.trim().is_empty() {
                continue;
            }
            *path = base
                .join(&*path)
                .to_str()
                .context("invalid config path")?
                .to_owned();
        }
    }
    Ok(())
}

fn resolve_tls_paths(base: &Path, tls: &mut Map<String, Value>) -> Result<()> {
    relative_paths(
        base,
        tls,
        &[
            "cert",
            "key",
            "ca-file",
            "client-ca-file",
            "client-cert-file",
            "client-key-file",
        ],
    )?;
    if let Some(certs) = tls.get_mut("certs").and_then(Value::as_array_mut) {
        for cert in certs.iter_mut().filter_map(Value::as_object_mut) {
            relative_paths(base, cert, &["cert-file", "key-file"])?;
        }
    }
    Ok(())
}

fn is_yaml_config_path(path: &Path) -> bool {
    if matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("yaml" | "yml")
    ) {
        return true;
    }
    // Atomic staged temp files (e.g. `config.test.yaml.12345.new` / `foo.yml.123.new`).
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    name.ends_with(".new")
        && (name.contains(".yaml.") || name.contains(".yml."))
}

fn resolve_sip003_plugin_opts_paths(base: &Path, raw: &str) -> Result<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push('\\');
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            ';' => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if escaped {
        cur.push('\\');
    }
    parts.push(cur);

    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        // Find first unescaped '='.
        let mut eq_idx = None;
        let mut esc = false;
        for (idx, ch) in part.char_indices() {
            if esc {
                esc = false;
                continue;
            }
            if ch == '\\' {
                esc = true;
            } else if ch == '=' {
                eq_idx = Some(idx);
                break;
            }
        }
        let Some(eq) = eq_idx else {
            out.push(part);
            continue;
        };
        let raw_key = &part[..eq];
        let raw_val = &part[eq + 1..];
        let key = unescape_sip003(raw_key);
        if matches!(key.as_str(), "certificate" | "cert" | "private-key" | "key") {
            let val = unescape_sip003(raw_val);
            if !val.trim().is_empty() && !val.trim_start().starts_with("-----BEGIN") {
                let resolved = base
                    .join(&val)
                    .to_str()
                    .context("invalid config path")?
                    .to_owned();
                out.push(format!("{raw_key}={}", escape_sip003(&resolved)));
                continue;
            }
        }
        out.push(part);
    }
    Ok(out.join(";"))
}

fn unescape_sip003(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    if escaped {
        out.push('\\');
    }
    out
}

fn escape_sip003(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | ';' | '=') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let cfg = Self::load_unvalidated(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_unvalidated(path: &Path) -> Result<Self> {
        let data = std::fs::read_to_string(path)?;
        Self::parse_unvalidated(path, &data)
    }

    pub fn parse(path: &Path, data: &str) -> Result<Self> {
        let cfg = Self::parse_unvalidated(path, data)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn parse_unvalidated(path: &Path, data: &str) -> Result<Self> {
        let mut cfg: Self = if is_yaml_config_path(path) {
            serde_yaml_ng::from_str(data).map_err(|e| match e.location() {
                Some(loc) => {
                    let msg = e.to_string();
                    let suffix = format!(" at line {} column {}", loc.line(), loc.column());
                    let detail = msg.strip_suffix(&suffix).unwrap_or(&msg);
                    anyhow::anyhow!(
                        "invalid YAML configuration at line {}, column {}: {detail}",
                        loc.line(),
                        loc.column()
                    )
                }
                None => anyhow::anyhow!("invalid YAML configuration: {e}"),
            })?
        } else {
            anyhow::bail!("expected .yaml or .yml");
        };
        let directory = users::Directory::new(&cfg.users)?;
        for inbound in &mut cfg.inbounds {
            let node = &mut inbound.node;
            ensure!(
                node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                "dialer settings are outbound-only"
            );
            ensure!(
                node.bind_address.is_none(),
                "bind-address is outbound-only; set the inbound bind IP in listen"
            );
            ensure!(
                node.routing_mark.is_none(),
                "routing-mark is outbound-only"
            );
            if let Some(iface) = &node.interface_name {
                validate_interface_name(iface)?;
            }
            node.accounts = directory.expand(&node.kind, &mut node.options, true)?;
        }
        for node in &mut cfg.outbounds {
            if let Some(iface) = &node.interface_name {
                validate_interface_name(iface)?;
            }
            if let Some(mark) = node.routing_mark {
                ensure!(
                    (1..=i32::MAX as u32).contains(&mark),
                    "invalid outbound routing-mark {mark}"
                );
            }
            if node.kind == "reject" {
                ensure!(
                    node.interface_name.is_none()
                        && node.bind_address.is_none()
                        && node.routing_mark.is_none(),
                    "reject outbound {} cannot configure interface-name, bind-address, or routing-mark",
                    node.name
                );
            }
            directory.expand(&node.kind, &mut node.options, false)?;
        }
        cfg.dns.normalize();
        let base = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        cfg.config.data_dir = Some(match cfg.config.data_dir {
            Some(dir) if !dir.as_os_str().is_empty() => base.join(dir),
            _ => base.to_path_buf(),
        });
        if let Some(ui) = cfg.api.ui.take() {
            ensure!(!ui.as_os_str().is_empty(), "api.ui cannot be empty");
            cfg.api.ui = Some(base.join(ui));
        }
        cfg.dns.resolve_paths(base);
        cfg.mitm.resolve_paths(base);
        for node in cfg
            .inbounds
            .iter_mut()
            .map(|i| &mut i.node)
            .chain(&mut cfg.outbounds)
        {
            let options = &mut node.options;
            if let Some(tls) = options.get_mut("tls").and_then(Value::as_object_mut) {
                resolve_tls_paths(base, tls)?;
            }
            if matches!(node.kind.as_str(), "vless" | "ss" | "ss2022")
                && let Some(transport) = options.get_mut("transport").and_then(Value::as_object_mut)
            {
                let kind = transport
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                match (kind.as_deref(), transport.get_mut("config")) {
                    (Some("tls"), Some(Value::Object(cfg))) if node.kind == "vless" => {
                        resolve_tls_paths(base, cfg)?;
                    }
                    (Some("wss"), Some(Value::Object(cfg))) if node.kind == "vless" => {
                        if let Some(tls) = cfg.get_mut("tls").and_then(Value::as_object_mut) {
                            resolve_tls_paths(base, tls)?;
                        }
                    }
                    (Some("adtp-ftcp-mimic"), Some(Value::Object(cfg))) => {
                        if let Some(Value::String(obj)) = cfg.get_mut("ebpf-object")
                            && !obj.trim().is_empty()
                            && obj.trim() != "built-in"
                        {
                            *obj = base
                                .join(&*obj)
                                .to_str()
                                .context("invalid config path")?
                                .to_owned();
                        }
                    }
                    (Some("ws-plug-v2ray"), Some(Value::Object(opts)))
                        if matches!(node.kind.as_str(), "ss" | "ss2022") =>
                    {
                        for key in ["certificate", "cert", "private-key", "key"] {
                            if let Some(Value::String(path)) = opts.get_mut(key)
                                && !path.trim().is_empty()
                                && !path.trim_start().starts_with("-----BEGIN")
                            {
                                *path = base
                                    .join(&*path)
                                    .to_str()
                                    .context("invalid config path")?
                                    .to_owned();
                            }
                        }
                    }
                    (Some("ws-plug-v2ray"), Some(Value::String(raw)))
                        if matches!(node.kind.as_str(), "ss" | "ss2022") =>
                    {
                        *raw = resolve_sip003_plugin_opts_paths(base, raw)?;
                    }
                    (Some("tcp-plug-sip003"), Some(Value::Object(cfg)))
                        if matches!(node.kind.as_str(), "ss" | "ss2022") =>
                    {
                        if let Some(Value::String(raw)) = cfg.get_mut("opts") {
                            *raw = resolve_sip003_plugin_opts_paths(base, raw)?;
                        }
                    }
                    _ => {}
                }
            }
            if node.kind == "tailscale" {
                relative_paths(base, options, &["state-dir", "ca"])?;
            }
            if matches!(node.kind.as_str(), "wireguard" | "tailscale")
                && let Some(servers) = options.get_mut("dns").and_then(Value::as_array_mut)
            {
                for server in servers {
                    if let Value::String(raw) = server {
                        *raw = calibox_dns::resolve_ca_in_spec(raw, base);
                    }
                }
            }
            if node.kind == "hy2" {
                if let Some(security) =
                    options.get_mut("security").and_then(Value::as_object_mut)
                    && security.get("type").and_then(Value::as_str) == Some("masque")
                    && let Some(masque) =
                        security.get_mut("config").and_then(Value::as_object_mut)
                {
                    relative_paths(base, masque, &["dir"])?;
                }
                relative_paths(
                    base,
                    options,
                    &["ca", "client-cert-file", "client-key-file"],
                )?;
            }
        }
        Ok(cfg)
    }

    pub fn inbound(&self, name: &str) -> Result<&Inbound> {
        self.inbounds
            .iter()
            .find(|i| i.node.name == name)
            .with_context(|| format!("unknown inbound {name}"))
    }
}
