pub(crate) mod obfs;
pub(crate) mod shadow_tls;
pub(crate) mod sip003;
pub(crate) mod v2ray;

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use anyhow::{Result, anyhow, bail, ensure};
use calibox_transport::Stream;
use serde::Deserialize;
use serde_json::Value;
use tokio::net::TcpStream;

use self::{
    obfs::{HttpObfsClient, HttpObfsServer, ObfsConfig, ObfsMode, TlsObfsClient, TlsObfsServer},
    shadow_tls::ShadowTlsConfig,
    sip003::Sip003Process,
    v2ray::V2rayConfig,
};

/// SIP003 plugin options: either a standard SIP003 option string (`k=v;flag`) or a structured JSON object.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum PluginOpts {
    String(String),
    Map(BTreeMap<String, Value>),
}

impl PluginOpts {
    pub(crate) fn to_sip003_string(&self) -> String {
        match self {
            Self::String(s) => s.clone(),
            Self::Map(map) => {
                let mut parts = Vec::new();
                for (k, v) in map {
                    match v {
                        Value::Bool(true) => parts.push(escape_sip003(k)),
                        Value::Bool(false) | Value::Null => {}
                        Value::String(s) => {
                            parts.push(format!("{}={}", escape_sip003(k), escape_sip003(s)));
                        }
                        Value::Number(n) => {
                            parts.push(format!("{}={n}", escape_sip003(k)));
                        }
                        other => {
                            parts.push(format!(
                                "{}={}",
                                escape_sip003(k),
                                escape_sip003(&other.to_string())
                            ));
                        }
                    }
                }
                parts.join(";")
            }
        }
    }

    fn as_map(&self) -> BTreeMap<String, Value> {
        match self {
            Self::Map(map) => map.clone(),
            Self::String(s) => parse_sip003_string(s),
        }
    }
}

fn escape_sip003(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | ';' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn parse_sip003_string(raw: &str) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    let mut key = String::new();
    let mut val = String::new();
    let mut in_val = false;
    let mut escaped = false;

    let flush = |map: &mut BTreeMap<String, Value>, k: &mut String, v: &mut String, has_v: bool| {
        if k.is_empty() {
            v.clear();
            return;
        }
        let k_owned = std::mem::take(k);
        let v_owned = std::mem::take(v);
        if has_v {
            map.insert(k_owned, Value::String(v_owned));
        } else {
            map.insert(k_owned, Value::Bool(true));
        }
    };

    for c in raw.chars() {
        if escaped {
            if in_val {
                val.push(c);
            } else {
                key.push(c);
            }
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            ';' => {
                flush(&mut map, &mut key, &mut val, in_val);
                in_val = false;
            }
            '=' if !in_val => in_val = true,
            _ => {
                if in_val {
                    val.push(c);
                } else {
                    key.push(c);
                }
            }
        }
    }
    flush(&mut map, &mut key, &mut val, in_val);
    map
}

fn get_str(map: &BTreeMap<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = map.get(*k) {
            match v {
                Value::String(s) if !s.is_empty() => return Some(s.clone()),
                Value::Number(n) => return Some(n.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn get_bool(map: &BTreeMap<String, Value>, keys: &[&str]) -> Result<Option<bool>> {
    for k in keys {
        if let Some(v) = map.get(*k) {
            return match v {
                Value::Bool(b) => Ok(Some(*b)),
                Value::String(s) => match s.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" => Ok(Some(true)),
                    "0" | "false" | "no" => Ok(Some(false)),
                    _ => bail!("invalid boolean value for plugin option '{k}'"),
                },
                _ => bail!("invalid boolean value for plugin option '{k}'"),
            };
        }
    }
    Ok(None)
}

fn get_u8(map: &BTreeMap<String, Value>, keys: &[&str]) -> Result<Option<u8>> {
    for k in keys {
        if let Some(v) = map.get(*k) {
            return match v {
                Value::Number(n) => n
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .map(Some)
                    .ok_or_else(|| anyhow!("invalid integer for plugin option '{k}'")),
                Value::String(s) => s
                    .parse::<u8>()
                    .map(Some)
                    .map_err(|_| anyhow!("invalid integer for plugin option '{k}'")),
                _ => bail!("invalid integer for plugin option '{k}'"),
            };
        }
    }
    Ok(None)
}

fn get_string_list(map: &BTreeMap<String, Value>, keys: &[&str]) -> Result<Vec<String>> {
    for k in keys {
        if let Some(v) = map.get(*k) {
            return match v {
                Value::Array(arr) => arr
                    .iter()
                    .map(|item| {
                        item.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| anyhow!("invalid string list for plugin option '{k}'"))
                    })
                    .collect(),
                Value::String(s) => Ok(s
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()),
                _ => bail!("invalid list for plugin option '{k}'"),
            };
        }
    }
    Ok(Vec::new())
}

fn get_headers(map: &BTreeMap<String, Value>) -> Result<BTreeMap<String, String>> {
    let Some(v) = map.get("headers") else {
        return Ok(BTreeMap::new());
    };
    let Value::Object(obj) = v else {
        bail!("v2ray-plugin headers must be a map");
    };
    let mut out = BTreeMap::new();
    for (k, val) in obj {
        let s = val
            .as_str()
            .ok_or_else(|| anyhow!("v2ray-plugin header '{k}' must be a string"))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

#[derive(Clone)]
pub(crate) enum ClientPlugin {
    None,
    Obfs(ObfsConfig),
    V2ray(V2rayConfig),
    ShadowTls(ShadowTlsConfig),
    External(Arc<Sip003Process>),
}

#[derive(Clone)]
pub(crate) enum ServerPlugin {
    None,
    Obfs(ObfsMode),
    V2ray(V2rayConfig),
    ShadowTls(ShadowTlsConfig),
    External {
        program: String,
        opts: Option<String>,
    },
}

fn parse_obfs(opts: &BTreeMap<String, Value>, default_host: &str, port: u16) -> Result<ObfsConfig> {
    let mode_str = get_str(opts, &["mode", "obfs"]).unwrap_or_else(|| "http".to_owned());
    let mode = match mode_str.as_str() {
        "http" => ObfsMode::Http,
        "tls" => ObfsMode::Tls,
        other => bail!("unsupported simple-obfs mode '{other}'"),
    };
    let host = get_str(opts, &["host", "obfs-host"]).unwrap_or_else(|| {
        if default_host.is_empty() {
            "bing.com".to_owned()
        } else {
            default_host.to_owned()
        }
    });
    Ok(ObfsConfig { mode, host, port })
}

pub(crate) fn build_client(
    plugin: Option<&str>,
    plugin_opts: Option<&PluginOpts>,
    server_host: &str,
    server_port: u16,
    chained: bool,
) -> Result<ClientPlugin> {
    let Some(name) = plugin else {
        ensure!(
            plugin_opts.is_none(),
            "plugin-opts requires plugin to be specified"
        );
        return Ok(ClientPlugin::None);
    };
    ensure!(!name.is_empty(), "plugin name must not be empty");
    let map = plugin_opts.map(PluginOpts::as_map).unwrap_or_default();
    match name {
        "obfs" | "simple-obfs" | "obfs-local" => Ok(ClientPlugin::Obfs(parse_obfs(
            &map,
            server_host,
            server_port,
        )?)),
        "v2ray-plugin" => {
            let mode = get_str(&map, &["mode"]).unwrap_or_else(|| "websocket".to_owned());
            ensure!(
                mode == "websocket",
                "v2ray-plugin only supports mode=websocket"
            );
            ensure!(
                !get_bool(&map, &["mux"])?.unwrap_or(false),
                "v2ray-plugin mux is not supported in-process"
            );
            let host = get_str(&map, &["host"]).unwrap_or_else(|| server_host.to_owned());
            let path = get_str(&map, &["path"]).unwrap_or_else(|| "/".to_owned());
            let tls = get_bool(&map, &["tls"])?.unwrap_or(false);
            let skip_cert_verify =
                get_bool(&map, &["skip-cert-verify", "skip_cert_verify"])?.unwrap_or(false);
            let headers = get_headers(&map)?;
            Ok(ClientPlugin::V2ray(V2rayConfig::build_client(
                host,
                path,
                tls,
                skip_cert_verify,
                headers,
            )?))
        }
        "shadow-tls" => {
            let version = get_u8(&map, &["version"])?.unwrap_or(2);
            let password = get_str(&map, &["password"])
                .ok_or_else(|| anyhow!("shadow-tls requires password"))?;
            let host = get_str(&map, &["host"]).unwrap_or_else(|| server_host.to_owned());
            let skip_cert_verify =
                get_bool(&map, &["skip-cert-verify", "skip_cert_verify"])?.unwrap_or(false);
            let strict_mode = get_bool(&map, &["strict-mode", "strict_mode"])?.unwrap_or(false);
            let alpn = get_string_list(&map, &["alpn"])?;
            Ok(ClientPlugin::ShadowTls(ShadowTlsConfig::build_client(
                version,
                password,
                host,
                skip_cert_verify,
                strict_mode,
                alpn,
            )?))
        }
        program => {
            ensure!(!chained, "external SIP003 cannot use dialer-proxy");
            let opts_str = plugin_opts.map(PluginOpts::to_sip003_string);
            let proc = Sip003Process::spawn_client(
                program,
                server_host,
                server_port,
                opts_str.as_deref(),
            )?;
            Ok(ClientPlugin::External(Arc::new(proc)))
        }
    }
}

pub(crate) fn build_server(
    plugin: Option<&str>,
    plugin_opts: Option<&PluginOpts>,
) -> Result<ServerPlugin> {
    let Some(name) = plugin else {
        ensure!(
            plugin_opts.is_none(),
            "plugin-opts requires plugin to be specified"
        );
        return Ok(ServerPlugin::None);
    };
    ensure!(!name.is_empty(), "plugin name must not be empty");
    let map = plugin_opts.map(PluginOpts::as_map).unwrap_or_default();
    match name {
        "obfs" | "simple-obfs" | "obfs-server" => {
            let cfg = parse_obfs(&map, "", 0)?;
            Ok(ServerPlugin::Obfs(cfg.mode))
        }
        "v2ray-plugin" => {
            let mode = get_str(&map, &["mode"]).unwrap_or_else(|| "websocket".to_owned());
            ensure!(
                mode == "websocket",
                "v2ray-plugin only supports mode=websocket"
            );
            ensure!(
                !get_bool(&map, &["mux"])?.unwrap_or(false),
                "v2ray-plugin mux is not supported in-process"
            );
            let host = get_str(&map, &["host"]).unwrap_or_default();
            let path = get_str(&map, &["path"]).unwrap_or_else(|| "/".to_owned());
            let tls = get_bool(&map, &["tls"])?.unwrap_or(false);
            let cert = get_str(&map, &["certificate", "cert"]);
            let key = get_str(&map, &["private-key", "key"]);
            Ok(ServerPlugin::V2ray(V2rayConfig::build_server(
                host,
                path,
                tls,
                cert.as_deref(),
                key.as_deref(),
            )?))
        }
        "shadow-tls" => {
            let version = get_u8(&map, &["version"])?.unwrap_or(2);
            let password = get_str(&map, &["password"])
                .ok_or_else(|| anyhow!("shadow-tls requires password"))?;
            let host = get_str(&map, &["host"]).unwrap_or_default();
            let handshake = get_str(&map, &["handshake-server", "handshake"]);
            let strict_mode = get_bool(&map, &["strict-mode", "strict_mode"])?.unwrap_or(false);
            Ok(ServerPlugin::ShadowTls(ShadowTlsConfig::build_server(
                version,
                password,
                host,
                handshake,
                strict_mode,
            )?))
        }
        program => {
            let opts = plugin_opts.map(PluginOpts::to_sip003_string);
            Ok(ServerPlugin::External {
                program: program.to_owned(),
                opts,
            })
        }
    }
}

impl ClientPlugin {
    pub(crate) async fn dial(
        &self,
        host: &str,
        port: u16,
        tfo: bool,
        dialer: Option<&calibox_transport::Dialer>,
    ) -> Result<Stream> {
        if let Self::External(proc) = self {
            let stream = proc.connect_local().await?;
            return Ok(Box::new(stream));
        }
        let tcp: Stream = match dialer {
            Some(d) => d.tcp(host, port).await?,
            None => Box::new(crate::tfo::connect(host, port, tfo).await?),
        };
        match self {
            Self::None => Ok(tcp),
            Self::Obfs(cfg) => match cfg.mode {
                ObfsMode::Http => Ok(Box::new(HttpObfsClient::new(
                    tcp,
                    cfg.host.clone(),
                    cfg.port,
                ))),
                ObfsMode::Tls => Ok(Box::new(TlsObfsClient::new(tcp, cfg.host.clone()))),
            },
            Self::V2ray(cfg) => cfg.wrap_client(tcp).await,
            Self::ShadowTls(cfg) => cfg.wrap_client(tcp).await,
            Self::External(_) => unreachable!(),
        }
    }
}

impl ServerPlugin {
    pub(crate) fn spawn_external(
        &self,
        listen: SocketAddr,
        local_addr: SocketAddr,
    ) -> Result<Option<Sip003Process>> {
        match self {
            Self::External { program, opts } => Ok(Some(Sip003Process::spawn_server(
                program,
                listen,
                local_addr,
                opts.as_deref(),
            )?)),
            _ => Ok(None),
        }
    }

    pub(crate) fn is_external(&self) -> bool {
        matches!(self, Self::External { .. })
    }

    pub(crate) async fn accept(&self, tcp: TcpStream) -> Result<Stream> {
        match self {
            Self::None | Self::External { .. } => Ok(Box::new(tcp)),
            Self::Obfs(ObfsMode::Http) => Ok(Box::new(HttpObfsServer::new(tcp))),
            Self::Obfs(ObfsMode::Tls) => Ok(Box::new(TlsObfsServer::new(tcp))),
            Self::V2ray(cfg) => cfg.wrap_server(tcp).await,
            Self::ShadowTls(cfg) => match cfg.version {
                2 => cfg.server_v2_safe(tcp).await,
                3 => cfg.wrap_server(tcp).await,
                _ => bail!("unsupported shadow-tls version"),
            },
        }
    }
}
