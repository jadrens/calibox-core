mod users;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};
pub use users::User;

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub url: String,
    pub sha256: String,
}

#[derive(Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Updates {
    pub core: Option<Artifact>,
    pub geoip: Option<Artifact>,
    pub geosite: Option<Artifact>,
    pub ui: Option<Artifact>,
}

#[derive(Deserialize, Clone)]
pub struct Node {
    #[serde(skip)]
    pub accounts: Vec<Option<std::sync::Arc<str>>>,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "dialer-proxy", default, deserialize_with = "present")]
    pub dialer_proxy: Option<String>,
    #[serde(rename = "allowed-dialer-group", default, deserialize_with = "present")]
    pub allowed_dialer_group: Option<Vec<String>>,
    #[serde(flatten)]
    options: Map<String, Value>,
}
// An explicit null must never widen the API allowlist or turn a proxy into a direct dial.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl Node {
    pub fn udp_enabled(&self) -> bool {
        match self.kind.as_str() {
            "direct" | "socks5" | "mixed" => true,
            "tproxy" | "vless" | "hy2" | "ss" | "ss2022" => self
                .options
                .get("udp")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            _ => false,
        }
    }

    pub fn decode<T: DeserializeOwned>(&self) -> Result<T> {
        let mut fields = self.options.clone();
        if matches!(self.kind.as_str(), "http" | "https" | "socks5" | "mixed") {
            fields.insert("type".into(), Value::String(self.kind.clone()));
        }
        serde_json::from_value(Value::Object(fields))
            .map_err(|_| anyhow::anyhow!("invalid {} settings for {}", self.kind, self.name))
    }
}
#[derive(Deserialize, Clone)]
pub struct Inbound {
    pub listen: SocketAddr,
    #[serde(flatten)]
    pub node: Node,
}
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub tun: Option<Tun>,
    pub system_proxy: Option<Binding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub inbound: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    pub inbound: String,
    #[serde(flatten)]
    pub options: calibox_tun::Config,
}
#[derive(Default, Clone, Copy, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProcessMode {
    Strict,
    Always,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct CoreConfig {
    pub data_dir: Option<PathBuf>,
    pub mode: Mode,
    pub find_process_mode: Option<ProcessMode>,
    pub persist_runtime_config: bool,
    pub save_test_history: bool,
    pub updates: Updates,
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ApiConfig {
    pub listen: Option<SocketAddr>,
    pub secret: Option<String>,
    pub ui: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    #[serde(default)]
    pub config: CoreConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub users: Vec<User>,
    pub inbounds: Vec<Inbound>,
    #[serde(default)]
    pub outbounds: Vec<Node>,
    #[serde(default)]
    pub groups: Vec<calibox_group::Group>,
    #[serde(default)]
    pub dns: calibox_dns::Config,
    #[serde(default)]
    pub sniffer: calibox_sniffer::Config,
    #[serde(default)]
    pub proxy: Proxy,
    pub route: Vec<String>,
}

fn relative_paths(base: &Path, options: &mut Map<String, Value>, keys: &[&str]) -> Result<()> {
    for key in keys {
        if let Some(Value::String(path)) = options.get_mut(*key) {
            *path = base
                .join(&*path)
                .to_str()
                .context("invalid config path")?
                .to_owned();
        }
    }
    Ok(())
}
impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let data = std::fs::read_to_string(path)?;
        Self::parse(path, &data)
    }
    pub fn parse(path: &Path, data: &str) -> Result<Self> {
        let mut cfg: Self = match path.extension().and_then(|s| s.to_str()) {
            Some("yaml" | "yml") => serde_yaml_ng::from_str(data).map_err(|e| {
                anyhow::anyhow!(
                    "invalid YAML configuration at {:?}",
                    e.location().map(|l| (l.line(), l.column()))
                )
            })?,
            _ => anyhow::bail!("expected .yaml or .yml"),
        };
        let directory = users::Directory::new(&cfg.users)?;
        for inbound in &mut cfg.inbounds {
            let node = &mut inbound.node;
            ensure!(
                node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                "dialer settings are outbound-only"
            );
            node.accounts = directory.expand(&node.kind, &mut node.options, true)?;
        }
        for node in &mut cfg.outbounds {
            directory.expand(&node.kind, &mut node.options, false)?;
        }
        cfg.dns.normalize();
        let base = path.parent().unwrap_or(Path::new("."));
        cfg.config.data_dir =
            Some(base.join(cfg.config.data_dir.unwrap_or_else(|| PathBuf::from("."))));
        if let Some(ui) = cfg.api.ui.take() {
            ensure!(!ui.as_os_str().is_empty(), "api.ui cannot be empty");
            cfg.api.ui = Some(base.join(ui));
        }
        cfg.dns.resolve_paths(base);
        for node in cfg
            .inbounds
            .iter_mut()
            .map(|i| &mut i.node)
            .chain(&mut cfg.outbounds)
        {
            let options = &mut node.options;
            if let Some(tls) = options.get_mut("tls").and_then(Value::as_object_mut) {
                relative_paths(base, tls, &["cert", "key", "ca-file"])?;
                if let Some(certs) = tls.get_mut("certificates").and_then(Value::as_array_mut) {
                    for cert in certs.iter_mut().filter_map(Value::as_object_mut) {
                        relative_paths(base, cert, &["certificate-file", "key-file"])?;
                    }
                }
            }
            if node.kind == "hy2" {
                if let Some(masquerade) =
                    options.get_mut("masquerade").and_then(Value::as_object_mut)
                {
                    relative_paths(base, masquerade, &["dir"])?;
                }
                relative_paths(base, options, &["cert", "key", "ca"])?;
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn inbound(&self, name: &str) -> Result<&Inbound> {
        self.inbounds
            .iter()
            .find(|i| i.node.name == name)
            .with_context(|| format!("unknown inbound {name}"))
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.inbounds.is_empty() && !self.route.is_empty(),
            "inbounds and route required"
        );
        let mut names = HashSet::new();
        let mut addresses = HashSet::new();
        ensure!(self.dns.mode == "fake-ip", "only fake-ip DNS is supported");
        self.sniffer.validate()?;
        if self.dns.enable {
            ensure!(self.dns.listen.port() != 0, "DNS port must be nonzero");
            addresses.insert(self.dns.listen);
        }
        for i in &self.inbounds {
            ensure!(
                !i.node.name.trim().is_empty() && names.insert(&i.node.name),
                "duplicate or empty inbound"
            );
            ensure!(
                i.listen.port() != 0 && addresses.insert(i.listen),
                "conflicting listen address {}",
                i.listen
            );
        }
        if let Some(api) = self.api.listen {
            ensure!(
                api.port() != 0 && addresses.insert(api),
                "invalid API listen address"
            );
            ensure!(
                api.ip().is_loopback()
                    || self
                        .api
                        .secret
                        .as_ref()
                        .is_some_and(|s| !s.trim().is_empty()),
                "non-loopback API requires secret"
            );
        }
        if let Some(tun) = &self.proxy.tun {
            self.inbound(&tun.inbound)?;
        }
        if let Some(system) = &self.proxy.system_proxy {
            let listener = self.inbound(&system.inbound)?;
            ensure!(
                matches!(listener.node.kind.as_str(), "http" | "socks5" | "mixed"),
                "system-proxy requires HTTP, SOCKS5 or mixed"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_config_block_parses_all_fields_and_rejects_stray_top_level_keys() {
        let base = |extra: &str| {
            format!(
                r#"
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:17891' }}
route:
  - 'MATCH,DIRECT'
{extra}
"#
            )
        };

        let minimal = Config::parse(Path::new("cfg.yaml"), &base("")).unwrap();
        assert_eq!(minimal.config.mode, Mode::Rule);
        assert!(!minimal.config.persist_runtime_config);
        assert!(!minimal.config.save_test_history);
        assert!(minimal.api.listen.is_none());
        assert!(minimal.api.ui.is_none());

        let full = Config::parse(
            Path::new("dir/cfg.yaml"),
            &base(
                r#"
config:
  data-dir: ./state
  mode: global
  find-process-mode: always
  persist-runtime-config: true
  save-test-history: true
  updates:
    core: { url: 'https://updates.example.org/core', sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }
api:
  listen: '127.0.0.1:19090'
  secret: test-secret
  ui: ./dashboard
"#,
            ),
        )
        .unwrap();
        assert_eq!(full.config.data_dir, Some(PathBuf::from("dir/./state")));
        assert_eq!(full.api.listen, Some("127.0.0.1:19090".parse().unwrap()));
        assert_eq!(full.api.secret.as_deref(), Some("test-secret"));
        assert_eq!(full.api.ui, Some(PathBuf::from("dir/./dashboard")));
        assert_eq!(full.config.mode, Mode::Global);
        assert_eq!(full.config.find_process_mode, Some(ProcessMode::Always));
        assert!(full.config.persist_runtime_config);
        assert!(full.config.save_test_history);
        assert!(full.config.updates.core.is_some());

        assert!(Config::parse(Path::new("cfg.yaml"), &base("api: { ui: '' }"),).is_err());

        for stray in [
            "data-dir: .",
            "external-controller: '127.0.0.1:19090'",
            "secret: s",
            "ui: ./dashboard",
            "external-ui: ./dashboard",
            "listen: '127.0.0.1:19090'",
            "mode: rule",
            "find-process-mode: strict",
            "persist-runtime-config: true",
            "save-test-history: true",
            "updates: {}",
            "unknown-top-key: 1",
            "config:\n  external-controller: '127.0.0.1:19090'",
            "config:\n  secret: s",
            "config:\n  ui: ./dashboard",
        ] {
            assert!(
                Config::parse(Path::new("cfg.yaml"), &base(stray)).is_err(),
                "stray/misplaced key must fail: {stray}"
            );
        }
    }
}
