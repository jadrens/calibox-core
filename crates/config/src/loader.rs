use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use crate::{
    Config, Inbound, Protocol, Role, paths, paths::resolve_tls_paths, users,
    validate::validate_interface_name,
};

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
    name.ends_with(".new") && (name.contains(".yaml.") || name.contains(".yml."))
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
            serde_yaml_ng::from_str(&crate::version::body(data)?).map_err(|e| {
                match e.location() {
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
                }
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
            ensure!(node.routing_mark.is_none(), "routing-mark is outbound-only");
            ensure!(node.rate_limit.is_none(), "rate-limit is outbound-only");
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
            if node.role() == Role::Reject {
                ensure!(
                    node.interface_name.is_none()
                        && node.bind_address.is_none()
                        && node.routing_mark.is_none(),
                    "reject outbound {} cannot configure interface-name, bind-address, or routing-mark",
                    node.name
                );
            }
            node.accounts = directory.expand(&node.kind, &mut node.options, false)?;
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
            paths::reality(base, options)?;
            paths::adtp_http_target(base, options)?;
            if let Some(protocol) = Protocol::find(&node.kind) {
                (protocol.resolve_paths)(base, options)?;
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
