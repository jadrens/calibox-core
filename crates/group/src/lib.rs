use anyhow::{Context, Result, ensure};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::{fs::File, io::ErrorKind, path::PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwitchBehavior {
    #[default]
    #[serde(rename = "reset-conn")]
    ResetConn,
    #[serde(rename = "keep-conn")]
    KeepConn,
    #[serde(rename = "trans-conn")]
    TransConn,
}

impl SwitchBehavior {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResetConn => "reset-conn",
            Self::KeepConn => "keep-conn",
            Self::TransConn => "trans-conn",
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub proxies: Vec<String>,
    #[serde(rename = "enable-hidden")]
    pub hidden: Option<bool>,
    #[serde(default, rename = "switch-behavior", alias = "switch-behaviour")]
    pub switch_behavior: SwitchBehavior,
}

pub struct Groups {
    nodes: HashSet<String>,
    choices: BTreeMap<String, Vec<String>>,
    behaviors: BTreeMap<String, SwitchBehavior>,
    store: Option<PathBuf>,
    writer: Mutex<()>,
    selected: RwLock<BTreeMap<String, String>>,
}
impl Groups {
    pub fn new(nodes: impl IntoIterator<Item = String>, groups: Vec<Group>) -> Result<Self> {
        let mut seen = HashSet::new();
        for node in nodes {
            ensure!(
                !node.trim().is_empty() && seen.insert(node),
                "duplicate or invalid outbound"
            );
        }
        let mut all = seen;
        all.insert("DIRECT".to_owned());
        all.insert("REJECT".to_owned());
        let mut choices = BTreeMap::new();
        let mut behaviors = BTreeMap::new();
        let mut selected = BTreeMap::new();
        for group in groups {
            let name = group.name;
            ensure!(
                !name.trim().is_empty()
                    && group.kind == "select"
                    && !all.contains(&name)
                    && !choices.contains_key(&name),
                "duplicate or invalid group {name}"
            );
            selected.insert(
                name.clone(),
                group.proxies.first().context("empty group")?.clone(),
            );
            behaviors.insert(name.clone(), group.switch_behavior);
            choices.insert(name, group.proxies);
        }
        // Remove all groups whose dependencies are already known, including unselected edges.
        let mut ready = all.clone();
        while ready.len() < all.len() + choices.len() {
            let before = ready.len();
            for (name, members) in &choices {
                if members.iter().all(|m| ready.contains(m)) {
                    ready.insert(name.clone());
                }
            }
            ensure!(
                ready.len() > before,
                "group cycle or missing outbound in {:?}",
                choices
                    .keys()
                    .filter(|n| !ready.contains(*n))
                    .collect::<Vec<_>>()
            );
        }
        Ok(Self {
            nodes: all,
            store: None,
            writer: Mutex::new(()),
            choices,
            behaviors,
            selected: RwLock::new(selected),
        })
    }
    pub fn resolve(&self, target: &str) -> Result<String> {
        let selected = self.selected.read();
        let mut node = target;
        while let Some(next) = selected.get(node) {
            node = next;
        }
        ensure!(self.nodes.contains(node), "unknown target {node}");
        Ok(node.to_owned())
    }
    /// Clash lists the final node first. Take one read lock for the entire decision.
    pub fn chains(&self, target: &str) -> Result<Vec<String>> {
        let selected = self.selected.read();
        let mut node = target;
        let mut path = vec![target.to_owned()];
        while let Some(next) = selected.get(node) {
            path.push(next.clone());
            node = next;
        }
        ensure!(self.nodes.contains(node), "unknown target {node}");
        path.reverse();
        Ok(path)
    }
    pub fn with_store(mut self, path: PathBuf) -> Result<Self> {
        let saved: BTreeMap<String, String> = match File::open(&path) {
            Ok(file) => serde_json::from_reader(file).context("invalid group selection file")?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error.into()),
        };
        for (name, member) in saved {
            if self.has_member(&name, &member) {
                self.selected.get_mut().insert(name, member);
            }
        }
        self.store = Some(path);
        Ok(self)
    }

    /// Restore persisted group selections that still exist and are valid members.
    pub fn restore(&mut self, saved: impl IntoIterator<Item = (String, String)>) {
        let selected = self.selected.get_mut();
        for (name, member) in saved {
            if self
                .choices
                .get(&name)
                .is_some_and(|items| items.iter().any(|v| v == &member))
            {
                selected.insert(name, member);
            }
        }
    }

    pub fn has_member(&self, name: &str, member: &str) -> bool {
        self.choices
            .get(name)
            .is_some_and(|items| items.iter().any(|v| v == member))
    }

    pub fn select(&self, name: &str, member: &str) -> Result<()> {
        ensure!(self.has_member(name, member), "not a group member");
        // Serialize writers without making the forwarding path wait for disk I/O.
        let _writer = self.writer.lock();
        let mut next = self.selected.read().clone();
        next.insert(name.into(), member.into());
        if let Some(path) = &self.store {
            let parent = path.parent().context("invalid selection path")?;
            std::fs::create_dir_all(parent)?;
            let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
            serde_json::to_writer(&mut tmp, &next)?;
            tmp.as_file().sync_all()?;
            tmp.persist(path)?;
        }
        *self.selected.write() = next;
        Ok(())
    }
    pub fn switch_behavior(&self, name: &str) -> Option<SwitchBehavior> {
        self.behaviors.get(name).copied()
    }
    pub fn snapshot(&self) -> Vec<(&str, &[String], String)> {
        let current = self.selected.read();
        self.choices
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice(), current[k].clone()))
            .collect()
    }
}
#[test]
fn reject_unselected_loop_and_reselect() {
    let group = |name: &str, second: &str| Group {
        name: name.into(),
        kind: "select".into(),
        hidden: None,
        switch_behavior: SwitchBehavior::default(),
        proxies: vec!["DIRECT".into(), second.into()],
    };
    assert!(Groups::new([], vec![group("a", "b"), group("b", "a")]).is_err());
    let groups = Groups::new([], vec![group("a", "b"), group("b", "REJECT")]).unwrap();
    groups.select("a", "b").unwrap();
    assert_eq!(groups.resolve("a").unwrap(), "DIRECT");
    groups.select("b", "REJECT").unwrap();
    assert_eq!(groups.resolve("a").unwrap(), "REJECT");
}

#[test]
fn restore_valid_members_and_reject_failed_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("choices.json");
    let load = |second: &str| {
        Groups::new(
            [],
            vec![Group {
                name: "pool".into(),
                kind: "select".into(),
                hidden: None,
                switch_behavior: SwitchBehavior::default(),
                proxies: vec!["DIRECT".into(), second.into()],
            }],
        )
        .unwrap()
        .with_store(path.clone())
        .unwrap()
    };
    load("REJECT").select("pool", "REJECT").unwrap();
    let restored = load("REJECT");
    assert_eq!(restored.chains("pool").unwrap(), ["REJECT", "pool"]);
    assert_eq!(load("DIRECT").resolve("pool").unwrap(), "DIRECT");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(restored.select("pool", "DIRECT").is_err());
    assert_eq!(restored.resolve("pool").unwrap(), "REJECT");
}

#[test]
fn builtin_direct_and_reject_can_be_overridden_without_duplicates() {
    let groups = Groups::new(
        ["DIRECT".into(), "REJECT".into(), "edge".into()],
        vec![Group {
            name: "pick".into(),
            kind: "select".into(),
            hidden: None,
            switch_behavior: SwitchBehavior::default(),
            proxies: vec!["edge".into(), "DIRECT".into(), "REJECT".into()],
        }],
    )
    .unwrap();
    assert_eq!(groups.resolve("DIRECT").unwrap(), "DIRECT");
    assert_eq!(groups.resolve("REJECT").unwrap(), "REJECT");
    assert_eq!(groups.resolve("pick").unwrap(), "edge");

    assert!(Groups::new(["DIRECT".into(), "DIRECT".into()], Vec::new()).is_err());
    assert!(Groups::new(["REJECT".into(), "REJECT".into()], Vec::new()).is_err());

    for reserved in ["DIRECT", "REJECT"] {
        assert!(
            Groups::new(
                [],
                vec![Group {
                    name: reserved.into(),
                    kind: "select".into(),
                    hidden: None,
                    switch_behavior: SwitchBehavior::default(),
                    proxies: vec!["DIRECT".into()],
                }],
            )
            .is_err()
        );
    }
}

#[test]
fn switch_behavior_defaults_to_reset_and_supports_aliases() {
    let def: Group = serde_json::from_value(serde_json::json!({
        "name": "g1",
        "type": "select",
        "proxies": ["DIRECT"]
    }))
    .unwrap();
    assert_eq!(def.switch_behavior, SwitchBehavior::ResetConn);
    assert_eq!(def.switch_behavior.as_str(), "reset-conn");

    let keep: Group = serde_json::from_value(serde_json::json!({
        "name": "g2",
        "type": "select",
        "switch-behavior": "keep-conn",
        "proxies": ["DIRECT"]
    }))
    .unwrap();
    assert_eq!(keep.switch_behavior, SwitchBehavior::KeepConn);

    let trans: Group = serde_json::from_value(serde_json::json!({
        "name": "g3",
        "type": "select",
        "switch-behaviour": "trans-conn",
        "proxies": ["DIRECT"]
    }))
    .unwrap();
    assert_eq!(trans.switch_behavior, SwitchBehavior::TransConn);

    assert!(
        serde_json::from_value::<Group>(serde_json::json!({
            "name": "bad",
            "type": "select",
            "switch-behavior": "invalid",
            "proxies": ["DIRECT"]
        }))
        .is_err()
    );
}
