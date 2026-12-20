use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::*;

struct Fake {
    values: Mutex<HashMap<Key, String>>,
    writes: Mutex<Vec<Key>>,
    fail_get: Option<Key>,
    fail_after_set: Option<Key>,
    ignore_set: Option<Key>,
}

impl Default for Fake {
    fn default() -> Self {
        let values = [
            (Key(ROOT, "mode"), "'auto'"),
            (Key(HTTP, "use-authentication"), "true"),
            (Key(HTTP, "host"), r#""old'host""#),
            (Key(HTTP, "port"), "8123"),
            (Key(HTTPS, "host"), "'secure.local'"),
            (Key(HTTPS, "port"), "9443"),
            (Key(FTP, "host"), "'ftp.local'"),
            (Key(SOCKS, "host"), "'socks.local'"),
            (Key(SOCKS, "port"), "1080"),
        ]
        .map(|(key, value)| (key, value.to_owned()))
        .into();
        Self {
            values: Mutex::new(values),
            writes: Mutex::default(),
            fail_get: None,
            fail_after_set: None,
            ignore_set: None,
        }
    }
}

impl Runner for Arc<Fake> {
    fn run(&self, args: &[&str]) -> Result<String> {
        let mut values = self.values.lock().unwrap();
        let key = *values
            .keys()
            .find(|key| key.0 == args[1] && key.1 == args[2])
            .expect("unexpected gsettings key");
        match args {
            ["get", _, _] => {
                ensure!(self.fail_get != Some(key), "read error");
                Ok(values[&key].clone())
            }
            ["set", _, _, value] => {
                let mut writes = self.writes.lock().unwrap();
                let first = !writes.contains(&key);
                writes.push(key);
                if self.ignore_set != Some(key) {
                    values.insert(key, value.to_string());
                }
                ensure!(!first || self.fail_after_set != Some(key), "write error");
                Ok(String::new())
            }
            _ => panic!("unexpected command"),
        }
    }
}

impl Fake {
    fn apply(self: &Arc<Self>, kind: &str, listen: &str) -> Result<Guard> {
        Guard::apply(kind, listen.parse().unwrap(), Box::new(self.clone()))
    }

    fn snapshot(&self) -> HashMap<Key, String> {
        self.values.lock().unwrap().clone()
    }
}

#[test]
fn http_restores_verbatim_on_caller_error() {
    let fake = Arc::new(Fake::default());
    let original = fake.snapshot();
    let use_proxy = || -> Result<()> {
        let _guard = fake.apply("http", "0.0.0.0:8000")?;
        let values = fake.snapshot();
        assert_eq!(values[&Key(ROOT, "mode")], "'manual'");
        for schema in [HTTP, HTTPS] {
            assert_eq!(values[&Key(schema, "host")], "'127.0.0.1'");
            assert_eq!(values[&Key(schema, "port")], "8000");
        }
        assert_eq!(values[&Key(HTTP, "use-authentication")], "false");
        assert_eq!(values[&Key(SOCKS, "host")], "''");
        assert_eq!(values[&Key(FTP, "host")], "''");
        bail!("caller failed")
    };
    assert_eq!(use_proxy().unwrap_err().to_string(), "caller failed");
    assert_eq!(fake.snapshot(), original);
}

#[test]
fn socks5_clears_overrides_and_skips_unchanged_values() {
    let fake = Arc::new(Fake::default());
    let original = fake.snapshot();
    let guard = fake.apply("socks5", "[::]:1080").unwrap();
    let values = fake.snapshot();
    assert_eq!(values[&Key(SOCKS, "host")], "'::1'");
    assert_eq!(values[&Key(SOCKS, "port")], "1080");
    for schema in [HTTP, HTTPS, FTP] {
        assert_eq!(values[&Key(schema, "host")], "''");
    }
    drop(guard);
    assert_eq!(fake.snapshot(), original);
    assert!(!fake.writes.lock().unwrap().contains(&Key(SOCKS, "port")));
}

#[test]
fn validates_and_reads_all_keys_before_writing() {
    let fake = Arc::new(Fake {
        fail_get: Some(Key(ROOT, "mode")),
        ..Fake::default()
    });
    assert!(fake.apply("unknown", "127.0.0.1:8000").is_err());
    assert!(fake.apply("http", "127.0.0.1:0").is_err());
    assert!(fake.apply("http", "127.0.0.1:8000").is_err());
    assert!(fake.writes.lock().unwrap().is_empty());
}

#[test]
fn restores_every_attempted_write_in_reverse_after_failure() {
    let fake = Arc::new(Fake {
        fail_after_set: Some(Key(HTTPS, "host")),
        ..Fake::default()
    });
    let original = fake.snapshot();
    assert!(fake.apply("http", "127.0.0.1:8000").is_err());
    assert_eq!(fake.snapshot(), original);
    let writes = fake.writes.lock().unwrap();
    assert_eq!(writes.len(), 8);
    assert!(writes[..4].iter().eq(writes[4..].iter().rev()));
}

#[test]
fn detects_silent_write_failure_and_rolls_back() {
    let fake = Arc::new(Fake {
        ignore_set: Some(Key(ROOT, "mode")),
        ..Fake::default()
    });
    let original = fake.snapshot();
    assert!(fake.apply("socks5", "[::1]:8000").is_err());
    assert_eq!(fake.snapshot(), original);
}

#[test]
fn gvariant_and_keyfile_ini_roundtrip_without_external_commands() {
    for raw in ["'none'", "'manual'", "'127.0.0.1'", "''", r#""old'host""#] {
        let gv = encode_gvariant_v(ValueKind::Str, raw).unwrap();
        assert_eq!(decode_gvariant_v(&gv).unwrap(), raw);
    }
    for raw in ["true", "false"] {
        let gv = encode_gvariant_v(ValueKind::Bool, raw).unwrap();
        assert_eq!(decode_gvariant_v(&gv).unwrap(), raw);
    }
    for raw in ["0", "1080", "8080"] {
        let gv = encode_gvariant_v(ValueKind::Int32, raw).unwrap();
        assert_eq!(decode_gvariant_v(&gv).unwrap(), raw);
    }

    let mode_spec = lookup_key_spec(ROOT, "mode").unwrap();
    let host_spec = lookup_key_spec(HTTP, "host").unwrap();
    let port_spec = lookup_key_spec(HTTP, "port").unwrap();

    assert_eq!(keyfile_get_from_str("", &mode_spec), "'none'");
    assert_eq!(keyfile_get_from_str("", &port_spec), "8080");

    let mut ini = String::new();
    ini = keyfile_update_str(&ini, &mode_spec, "'manual'");
    ini = keyfile_update_str(&ini, &host_spec, "'127.0.0.1'");
    ini = keyfile_update_str(&ini, &port_spec, "8000");
    assert_eq!(keyfile_get_from_str(&ini, &mode_spec), "'manual'");
    assert_eq!(keyfile_get_from_str(&ini, &host_spec), "'127.0.0.1'");
    assert_eq!(keyfile_get_from_str(&ini, &port_spec), "8000");

    ini = keyfile_update_str(&ini, &mode_spec, "'none'");
    assert_eq!(keyfile_get_from_str(&ini, &mode_spec), "'none'");

    // Verify GVDB DJB hash matches upstream dconf-service reference hashes.
    assert_eq!(gvdb_djb_hash(b"/system/proxy/mode"), 0xefbc_315e);
    assert_eq!(gvdb_djb_hash(b"/system/proxy/http/port"), 0x9101_0bed);
    assert_eq!(gvdb_djb_hash(b"/system/proxy/http/host"), 0x90fc_a906);
}
