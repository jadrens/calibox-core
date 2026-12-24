use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::path::PathBuf;
use url::Url;

fn control_url() -> Url {
    Url::parse("https://controlplane.tailscale.com").expect("the URL is valid")
}

fn hostname() -> String {
    "calibox".into()
}

fn enabled() -> bool {
    true
}

/// Has no `Debug`, because the key must not get into logs.
#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    #[serde(default)]
    pub(crate) auth_key: Option<String>,
    #[serde(default = "control_url")]
    pub(crate) control_url: Url,
    #[serde(default = "hostname")]
    pub(crate) hostname: String,
    /// The loader fills this in.
    pub(crate) state_dir: PathBuf,
    #[serde(default, rename = "enable-ephemeral")]
    pub(crate) ephemeral: bool,
    #[serde(default = "enabled", rename = "enable-accept-routes")]
    pub(crate) accept_routes: bool,
    #[serde(default)]
    pub(crate) exit_node: Option<String>,
    #[serde(default)]
    pub(crate) dns: Vec<String>,
    #[serde(default)]
    pub(crate) ca_file: Option<PathBuf>,
    #[serde(default = "enabled", rename = "enable-udp")]
    pub(crate) udp: bool,
}

impl Config {
    pub(crate) fn check(&self) -> Result<()> {
        ensure!(
            matches!(self.control_url.scheme(), "https" | "http") && self.control_url.has_host(),
            "control-url must be an HTTP or HTTPS address"
        );
        let label = |c: char| c.is_ascii_alphanumeric() || c == '-';
        ensure!(
            (1..=63).contains(&self.hostname.len())
                && self.hostname.chars().all(label)
                && !self.hostname.starts_with('-')
                && !self.hostname.ends_with('-'),
            "hostname may only have letters, digits and hyphens"
        );
        for (name, value) in [("auth-key", &self.auth_key), ("exit-node", &self.exit_node)] {
            let empty = value.as_ref().is_some_and(|value| value.trim().is_empty());
            ensure!(!empty, "{name} must not be empty");
        }
        if let Some(mode) = self
            .exit_node
            .as_deref()
            .and_then(|v| v.strip_prefix("auto:"))
        {
            ensure!(mode == "any", "exit-node: only auto:any is supported");
        }
        ensure!(
            !self.state_dir.as_os_str().is_empty(),
            "state-dir must not be empty"
        );
        calibox_dns::TunnelResolver::new(&self.dns).context("dns")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check(options: serde_json::Value) -> Result<()> {
        let mut all = json!({ "state-dir": "x" });
        let options = options.as_object().unwrap().clone();
        all.as_object_mut().unwrap().extend(options);
        serde_json::from_value::<Config>(all)?.check()
    }

    #[test]
    fn checks_options() {
        for good in [
            json!({}),
            json!({ "exit-node": "auto:any", "dns": ["tls://1.1.1.1"], "hostname": "my-pc" }),
            json!({ "control-url": "http://127.0.0.1:8080", "auth-key": "k" }),
        ] {
            check(good.clone()).unwrap_or_else(|error| panic!("{good}: {error}"));
        }
        for bad in [
            json!({ "control-url": "ftp://example.org" }),
            json!({ "hostname": "my pc" }),
            json!({ "hostname": "" }),
            json!({ "auth-key": " " }),
            json!({ "exit-node": "auto:best" }),
            json!({ "dns": ["system"] }),
            json!({ "accept-routes": true }),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
    }
}
