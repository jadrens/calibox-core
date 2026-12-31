//! `calibox-core add-nodes`: adds the nodes of share links to a configuration.

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use calibox_config::{Config, version};
use calibox_convert::{Format, Warnings};
use serde_json::{Map, Value, json};
use serde_yaml_ng::Value as Yaml;

const USAGE: &str = "calibox-core add-nodes [options] <config> [links]

Adds the nodes of share links (vless, hysteria2, tuic, anytls, ss, naive, sudoku, tsubasa), one
per line, to a calibox-core or Clash configuration. They also join the group of the last rule, or
the first 'select' group. Reads standard input when links is missing or '-'.

The file is written anew, so ITS COMMENTS ARE LOST.

  -o, --output <path>   write to another file and leave the configuration as it is
      --json            print the result as JSON
  -h, --help            print this help";

#[derive(Debug)]
struct Added {
    yaml: String,
    nodes: Vec<String>,
    group: Option<String>,
    warnings: Vec<String>,
}

pub fn run(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut files: Vec<String> = Vec::new();
    let mut output: Option<PathBuf> = None;
    let mut as_json = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-o" | "--output" => {
                output = Some(args.next().context("missing value for --output")?.into());
            }
            "--json" => as_json = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other if other.starts_with('-') && other != "-" => bail!("unknown option {other}"),
            _ => files.push(arg),
        }
    }
    let (config, links) = match files.as_slice() {
        [config] => (config, "-"),
        [config, links] => (config, links.as_str()),
        _ => bail!("expected a configuration and a file with links"),
    };
    let read =
        |path: &str| std::fs::read_to_string(path).with_context(|| format!("cannot read {path}"));
    let text = read(config)?;
    let links = if links == "-" {
        let mut links = String::new();
        std::io::stdin().read_to_string(&mut links)?;
        links
    } else {
        read(links)?
    };

    let added = add_nodes(&text, &links)?;
    match output {
        Some(path) => crate::convert_cli::write_private(&path, added.yaml.as_bytes())
            .with_context(|| format!("cannot write {}", path.display()))?,
        // Not a new file, because the service may run as another user that has to read it.
        None => {
            std::fs::write(config, &added.yaml).with_context(|| format!("cannot write {config}"))?
        }
    }
    if as_json {
        println!(
            "{}",
            json!({ "nodes": added.nodes, "group": added.group, "warnings": added.warnings })
        );
        return Ok(());
    }
    for warning in &added.warnings {
        eprintln!("warning: {warning}");
    }
    for name in &added.nodes {
        match &added.group {
            Some(group) => println!("added {name:?} to group {group:?}"),
            None => println!("added {name:?}"),
        }
    }
    Ok(())
}

fn add_nodes(text: &str, links: &str) -> Result<Added> {
    let ignored = Warnings::default();
    let parsed = calibox_convert::parse_links(text, &[], &ignored);
    let native = parsed.is_none()
        && Format::detect(&calibox_convert::parse_document(text)?) == Format::Calibox;
    let text = if native {
        version::upgrade(text)?
    } else {
        text.to_owned()
    };
    let mut root = match parsed {
        Some(links) => links?,
        None => calibox_convert::normalize(calibox_convert::parse_document(&text)?, &ignored)?,
    };
    let [nodes_key, groups_key, rules_key] = if native {
        ["outbounds", "groups", "route"]
    } else {
        ["proxies", "proxy-groups", "rules"]
    }
    .map(|name| actual_key(&root, name));

    let mut taken: Vec<String> = ["DIRECT", "REJECT", "GLOBAL"].map(str::to_owned).to_vec();
    for key in [&nodes_key, &groups_key] {
        let items = root.get(key).and_then(Value::as_array);
        let names = items
            .into_iter()
            .flatten()
            .filter_map(|item| item["name"].as_str());
        taken.extend(names.map(|name| name.trim().to_owned()));
    }
    let warnings = Warnings::default();
    let proxies = match calibox_convert::parse_links(links, &taken, &warnings) {
        Some(parsed) => parsed?.remove("proxies").unwrap_or_default(),
        None => bail!("no share links found; each line has to hold one, such as vless://"),
    };
    let outbounds = calibox_convert::convert_outbounds(&proxies, &warnings);
    let names: Vec<String> = outbounds
        .iter()
        .filter_map(|node| node["name"].as_str())
        .map(str::to_owned)
        .collect();
    check(&outbounds)?;

    let last_target = root
        .get(&rules_key)
        .and_then(Value::as_array)
        .and_then(|rules| rules.last()?.as_str())
        .and_then(|rule| rule.split(',').nth(1))
        .map(|target| target.trim().to_owned());
    let nodes = match proxies {
        Value::Array(proxies) if !native => proxies,
        _ => outbounds,
    };
    list(&mut root, &nodes_key)?.extend(nodes);
    let groups = root.get_mut(&groups_key).and_then(Value::as_array_mut);
    let group = groups.and_then(|groups| join_group(groups, last_target.as_deref(), &names));

    let root = Value::Object(root);
    // The core's own parser decides on the values; this one only knows the order of the keys.
    let order = serde_yaml_ng::from_str(&text).unwrap_or(Yaml::Null);
    let yaml = serde_yaml_ng::to_string(&ordered(&root, &order)?)?;
    ensure!(
        calibox_convert::parse_document(&yaml)? == root,
        "the configuration cannot be written without changing it"
    );
    Ok(Added {
        yaml,
        nodes: names,
        group,
        warnings: warnings.take(),
    })
}

/// Checks the options of the nodes. The rest of the file may need the device it is for.
fn check(outbounds: &[Value]) -> Result<()> {
    let minimal = json!({
        "inbounds": [{ "name": "in", "type": "socks5", "listen": "127.0.0.1:1080" }],
        "outbounds": outbounds,
        "route": ["MATCH,DIRECT"],
    });
    let text = version::header() + &minimal.to_string();
    let config = Config::parse(Path::new("config.yaml"), &text)?;
    crate::upgrade::build_engine(&config, Arc::new(crate::platform::Native), true, None)?;
    Ok(())
}

/// Keys can also be written like `Proxy_Groups`.
fn actual_key(root: &Map<String, Value>, name: &str) -> String {
    root.keys()
        .find(|key| key.trim().to_ascii_lowercase().replace('_', "-") == name)
        .map_or(name, String::as_str)
        .to_owned()
}

fn list<'a>(map: &'a mut Map<String, Value>, key: &str) -> Result<&'a mut Vec<Value>> {
    let value = map.entry(key).or_insert_with(|| json!([]));
    if value.is_null() {
        *value = json!([]);
    }
    value
        .as_array_mut()
        .with_context(|| format!("{key} is not a list"))
}

/// Appends the nodes, so that the default choice of the group stays the same.
fn join_group(groups: &mut [Value], preferred: Option<&str>, names: &[String]) -> Option<String> {
    let is_select = |group: &Value| {
        group["type"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("select"))
            && group["name"].is_string()
    };
    let index = groups
        .iter()
        .position(|group| is_select(group) && group["name"].as_str().map(str::trim) == preferred)
        .or_else(|| groups.iter().position(is_select))?;
    let group = groups[index].as_object_mut()?;
    let name = group["name"].as_str()?.trim().to_owned();
    list(group, "proxies")
        .ok()?
        .extend(names.iter().map(|name| json!(name)));
    Some(name)
}

/// The same value with its keys in the order that they have in `like`, and new keys at the end.
fn ordered(value: &Value, like: &Yaml) -> Result<Yaml> {
    Ok(match value {
        Value::Object(map) => {
            let mut keys: Vec<&str> = Vec::new();
            if let Yaml::Mapping(like) = like {
                keys.extend(
                    like.keys()
                        .filter_map(Yaml::as_str)
                        .filter(|k| map.contains_key(*k)),
                );
            }
            // A node reads better if it starts with these.
            for key in ["name", "type", "server", "port"]
                .into_iter()
                .chain(map.keys().map(String::as_str))
            {
                if map.contains_key(key) && !keys.contains(&key) {
                    keys.push(key);
                }
            }
            let mut out = serde_yaml_ng::Mapping::new();
            for key in keys {
                let like = like.get(key).unwrap_or(&Yaml::Null);
                out.insert(key.into(), ordered(&map[key], like)?);
            }
            Yaml::Mapping(out)
        }
        Value::Array(items) => Yaml::Sequence(
            items
                .iter()
                .enumerate()
                .map(|(i, item)| ordered(item, like.get(i).unwrap_or(&Yaml::Null)))
                .collect::<Result<_>>()?,
        ),
        scalar => serde_yaml_ng::to_value(scalar)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINKS: &str = "vless://11111111-1111-4111-8111-111111111111@192.0.2.9:443?security=tls&sni=a.test&type=ws&path=%2Fws#edge\nss://YWVzLTEyOC1nY206cHc@192.0.2.8:8388#edge\n";

    #[test]
    fn a_native_file_keeps_its_order_and_values() {
        let text = "version: 2\n# note\nroute:\n  - MATCH,main\ninbounds:\n  - name: in\n    type: socks5\n    listen: 127.0.0.1:1080\noutbounds:\n  - type: vless\n    name: edge\n    server: 192.0.2.1\n    port: 443\n    uuid: 22222222-2222-4222-8222-222222222222\n    transport:\n      type: reality\n      config: {server-name: a.test, public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE, short-id: 00e1}\ngroups:\n  - {name: ads, type: select, proxies: [REJECT, DIRECT]}\n  - {name: main, type: select, proxies: [edge]}\n";
        let added = add_nodes(text, LINKS).unwrap();
        assert_eq!(added.nodes, ["edge 2", "edge 3"]);
        assert_eq!(added.group.as_deref(), Some("main"));
        assert!(
            added.yaml.starts_with("version: 2\nroute:"),
            "{}",
            added.yaml
        );
        assert!(!added.yaml.contains("# note"));
        let at = |key: &str| added.yaml.find(key).unwrap();
        assert!(at("route:") < at("inbounds:") && at("inbounds:") < at("outbounds:"));
        let config = Config::parse(Path::new("c.yaml"), &added.yaml).unwrap();
        assert_eq!(config.outbounds.len(), 3);
        assert_eq!(config.groups[1].proxies, ["edge", "edge 2", "edge 3"]);
        let old = calibox_convert::parse_document(text).unwrap();
        let new = calibox_convert::parse_document(&added.yaml).unwrap();
        assert_eq!(new["outbounds"][0], old["outbounds"][0]);
        assert_eq!(
            new["outbounds"][0]["transport"]["config"]["short-id"],
            json!("00e1")
        );
        assert_eq!(new["groups"][0], old["groups"][0]);
    }

    #[test]
    fn a_clash_file_stays_a_clash_file() {
        let text = "proxies:\n  - {name: a, type: ss, server: 192.0.2.1, port: 1, cipher: aes-128-gcm, password: '0123'}\nproxy-groups:\n  - {name: Pick, type: select, proxies: [a]}\nrules:\n  - MATCH,Pick\n";
        let added = add_nodes(text, LINKS).unwrap();
        assert_eq!(added.group.as_deref(), Some("Pick"));
        let new = calibox_convert::parse_document(&added.yaml).unwrap();
        assert_eq!(new["proxies"][0]["password"], json!("0123"));
        assert_eq!(new["proxies"][1]["type"], json!("vless"));
        assert_eq!(
            new["proxy-groups"][0]["proxies"],
            json!(["a", "edge", "edge 2"])
        );
    }

    #[test]
    fn a_file_of_links_grows_and_other_text_is_refused() {
        let added = add_nodes(LINKS, LINKS).unwrap();
        assert_eq!(added.nodes, ["edge 3", "edge 4"]);
        assert_eq!(added.group, None);
        assert!(add_nodes("proxies: []\nrules: ['MATCH,DIRECT']\n", "hello").is_err());
        let error = add_nodes(LINKS, "vmess://secret").unwrap_err().to_string();
        assert!(error.contains("does not support vmess") && !error.contains("secret"));
    }

    #[test]
    fn bad_nodes_do_not_reach_the_file() {
        let text = "inbounds: []\noutbounds: []\nroute: ['MATCH,DIRECT']\n";
        assert!(add_nodes(text, "vless://not-a-uuid@192.0.2.1:443#x").is_err());
    }
}
