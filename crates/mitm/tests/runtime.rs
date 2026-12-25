//! Startup and dynamic-rule robustness of `MitmRuntime`.

use calibox_mitm::{CaptureConfig, CreateMitmRule, DynamicMitmHosts, MitmConfig, MitmRuntime};
use rusqlite::{Connection, params};

fn capture_cfg() -> CaptureConfig {
    serde_json::from_str("{}").unwrap()
}

#[test]
fn broken_optional_databases_do_not_prevent_startup() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("mitm.db"), b"this is not a sqlite database").unwrap();
    // A directory in place of the file cannot be opened as a database.
    std::fs::create_dir(dir.path().join("capture.db")).unwrap();

    let runtime = MitmRuntime::new(
        &MitmConfig::default(),
        &capture_cfg(),
        dir.path(),
        false,
        None,
    )
    .expect("runtime must start without mitm.db / capture.db");

    // Capture still works in memory; the dynamic store reports itself unavailable.
    runtime.capture().set_enabled(true);
    assert!(runtime.capture().is_enabled());
    assert!(runtime.list_rules().unwrap().is_empty());
    assert!(runtime.create_rule(CreateMitmRule::default()).is_err());
}

#[test]
fn mitm_is_off_when_cert_db_is_damaged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cert.db");
    std::fs::write(&path, b"this is not a sqlite database").unwrap();
    let enabled = MitmConfig {
        enable: true,
        hosts: vec!["*".into()],
        ..Default::default()
    };
    let start = |cfg: &MitmConfig| MitmRuntime::new(cfg, &capture_cfg(), dir.path(), false, None);

    let runtime = start(&enabled).expect("runtime must start without cert.db");
    assert!(!runtime.is_mitm_enabled());
    assert!(!runtime.should_intercept("example.com"));
    assert!(runtime.set_mitm_enabled(true).is_err());
    assert!(!runtime.is_mitm_enabled());
    // The file may still be repaired, so it is not replaced.
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"this is not a sqlite database"
    );

    std::fs::remove_file(&path).unwrap();
    runtime.set_mitm_enabled(true).unwrap();
    assert!(runtime.should_intercept("example.com"));

    // CA files from the configuration must work.
    let missing = Some(dir.path().join("missing.pem"));
    assert!(
        start(&MitmConfig {
            ca_cert: missing.clone(),
            ca_key: missing,
            ..enabled
        })
        .is_err()
    );
}

#[test]
fn one_bad_stored_rule_is_skipped_and_can_be_deleted() {
    let dir = tempfile::tempdir().unwrap();
    {
        let runtime = MitmRuntime::new(
            &MitmConfig::default(),
            &capture_cfg(),
            dir.path(),
            false,
            None,
        )
        .unwrap();
        runtime
            .create_rule(CreateMitmRule {
                name: Some("good".into()),
                rule: Some(r"^https?://ads\.example\.com/.* - reject-dict".into()),
                ..Default::default()
            })
            .unwrap();
    }
    // Rows a newer/older version (or a manual edit) could have left behind.
    let conn = Connection::open(dir.path().join("mitm.db")).unwrap();
    for (name, rule, kind) in [
        ("unknown-kind", None, Some("future-kind")),
        ("bad-inline", Some("^https?://([unclosed - reject"), None),
    ] {
        conn.execute(
            "INSERT INTO mitm_rules (name, rule, kind, pattern, action, enabled, priority, created_at, updated_at)
             VALUES (?1, ?2, ?3, '.*', 'reject', 1, 0, 0, 0)",
            params![name, rule, kind],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO mitm_hosts (host, excluded, created_at) VALUES ('bad host *', 0, 0)",
        [],
    )
    .unwrap();
    drop(conn);

    let runtime = MitmRuntime::new(
        &MitmConfig::default(),
        &capture_cfg(),
        dir.path(),
        false,
        None,
    )
    .expect("bad dynamic rows must not prevent startup");
    assert_eq!(
        runtime.status().rules_count,
        1,
        "only the valid rule is active"
    );
    let rules = runtime.list_rules().unwrap();
    assert_eq!(
        rules.len(),
        3,
        "bad rules stay visible so they can be removed"
    );
    for rule in rules.iter().filter(|rule| rule.name != "good") {
        assert!(runtime.delete_rule(rule.id).unwrap());
    }
    assert_eq!(runtime.list_rules().unwrap().len(), 1);
    assert_eq!(runtime.status().rules_count, 1);
}

#[test]
fn failed_reload_rolls_back_the_persisted_change() {
    let dir = tempfile::tempdir().unwrap();
    let module = dir.path().join("module.conf");
    std::fs::write(&module, "[MITM]\nhostname = static.example.com\n").unwrap();
    let cfg = MitmConfig {
        module_files: vec![module.clone()],
        ..Default::default()
    };
    let runtime = MitmRuntime::new(&cfg, &capture_cfg(), dir.path(), false, None).unwrap();
    let kept = runtime
        .create_rule(CreateMitmRule {
            name: Some("kept".into()),
            rule: Some(r"^https?://ads\.example\.com/.* - reject-dict".into()),
            ..Default::default()
        })
        .unwrap();

    // The static module disappears, so recompiling the merged rule set fails.
    std::fs::remove_file(&module).unwrap();
    assert!(
        runtime
            .create_rule(CreateMitmRule {
                name: Some("lost".into()),
                rule: Some(r"^https?://b\.example\.com/.* - reject".into()),
                ..Default::default()
            })
            .is_err()
    );
    assert!(runtime.delete_rule(kept.id).is_err());
    assert!(
        runtime
            .set_dynamic_hosts(DynamicMitmHosts {
                hosts: vec!["dyn.example.com".into()],
                excluded_hosts: vec![],
            })
            .is_err()
    );

    // Neither the store nor the running rule set changed.
    let names: Vec<_> = runtime
        .list_rules()
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(names, ["kept"]);
    assert!(runtime.get_hosts().unwrap().hosts.is_empty());
    assert_eq!(runtime.status().rules_count, 1);

    // Once the module is back the same request succeeds.
    std::fs::write(&module, "[MITM]\nhostname = static.example.com\n").unwrap();
    runtime
        .create_rule(CreateMitmRule {
            name: Some("lost".into()),
            rule: Some(r"^https?://b\.example\.com/.* - reject".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(runtime.status().rules_count, 2);
}

#[test]
fn without_persist_data_survives_a_reload_only() {
    let dir = tempfile::tempdir().unwrap();
    let mitm: MitmConfig = serde_json::from_str(r#"{"persist": false}"#).unwrap();
    let capture: CaptureConfig =
        serde_json::from_str(r#"{"enable": true, "persist": false}"#).unwrap();
    let new = |previous: Option<&MitmRuntime>| {
        MitmRuntime::new(&mitm, &capture, dir.path(), false, previous).unwrap()
    };
    let first = new(None);
    first
        .create_rule(CreateMitmRule {
            name: Some("ads".into()),
            rule: Some(r"^https?://ads\.example\.com/.* - reject-dict".into()),
            ..Default::default()
        })
        .unwrap();
    first
        .set_dynamic_hosts(DynamicMitmHosts {
            hosts: vec!["ads.example.com".into()],
            ..Default::default()
        })
        .unwrap();

    let reloaded = new(Some(&first));
    assert_eq!(reloaded.list_rules().unwrap().len(), 1);
    assert_eq!(reloaded.get_hosts().unwrap().hosts, ["ads.example.com"]);
    assert!(reloaded.has_rewrites());

    assert!(new(None).list_rules().unwrap().is_empty());
    assert!(!dir.path().join("mitm.db").exists());
    assert!(!dir.path().join("capture.db").exists());
}
