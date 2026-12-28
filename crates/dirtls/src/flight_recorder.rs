//! Opt-in connection anomaly flight recorder (`--features flight-recorder`).
//!
//! When the feature is disabled (the default), `FlowRecorder` compiles to a
//! zero-sized type with `#[inline(always)]` no-op methods and zero runtime cost.
//! When enabled, every flow records metadata and state-machine milestones in a
//! small per-flow buffer; normal flows are dropped with zero disk I/O, while
//! anomalous or errored flows are written as sanitized JSONL lines (never keys,
//! UUIDs, cookies, or application payloads). A background sampler logs process
//! RSS, FD count, and aggregate counters every 30 seconds.

#[cfg(not(feature = "flight-recorder"))]
mod imp {
    pub(crate) struct FlowRecorder;

    impl FlowRecorder {
        #[inline(always)]
        pub(crate) fn new_tcp(_host: &str, _port: u16) -> Self {
            Self
        }

        #[inline(always)]
        pub(crate) fn new_udp(_host: &str, _port: u16) -> Self {
            Self
        }

        #[inline(always)]
        pub(crate) fn set_path(&mut self, _path: &'static str) {}

        #[inline(always)]
        pub(crate) fn set_client_hello(&mut self, _hello: &[u8]) {}

        #[inline(always)]
        pub(crate) fn event(&mut self, _name: &'static str, _detail: impl FnOnce() -> String) {}

        #[inline(always)]
        pub(crate) fn set_bytes(&mut self, _up: u64, _down: u64) {}

        #[inline(always)]
        pub(crate) fn flag(&mut self, _anomaly: &'static str) {}

        #[inline(always)]
        pub(crate) fn set_error(&mut self, _err: impl std::fmt::Display) {}

        #[inline(always)]
        pub(crate) fn finish(&mut self) {}
    }
}

#[cfg(feature = "flight-recorder")]
mod imp {
    use std::{
        fmt::Write as _,
        fs::{self, File},
        io::{BufWriter, Write},
        path::{Path, PathBuf},
        sync::{
            Mutex, OnceLock,
            atomic::{AtomicU64, Ordering},
        },
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    const DEFAULT_PATH: &str = "calibox-flight-recorder.jsonl";
    const DEFAULT_MAX_BYTES: u64 = 100 * 1024 * 1024;
    const MAX_EVENTS: usize = 32;
    const HEALTH_INTERVAL: Duration = Duration::from_secs(30);

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static TOTAL_FLOWS: AtomicU64 = AtomicU64::new(0);
    static ACTIVE_FLOWS: AtomicU64 = AtomicU64::new(0);
    static ANOMALIES_WRITTEN: AtomicU64 = AtomicU64::new(0);
    static PATH_SPLICE: AtomicU64 = AtomicU64::new(0);
    static PATH_IN_PLACE: AtomicU64 = AtomicU64::new(0);
    static PATH_FALLBACK: AtomicU64 = AtomicU64::new(0);
    static PATH_XUDP: AtomicU64 = AtomicU64::new(0);
    static SINK: OnceLock<Option<RecorderSink>> = OnceLock::new();

    struct FileWriter {
        path: PathBuf,
        max_bytes: u64,
        written: u64,
        out: Option<BufWriter<File>>,
    }

    impl FileWriter {
        fn new(path: PathBuf, max_bytes: u64) -> Self {
            let file = calibox_transport::open_private_log(&path, false).ok();
            let written = file
                .as_ref()
                .and_then(|f| f.metadata().ok())
                .map(|m| m.len())
                .unwrap_or(0);
            let out = file.map(BufWriter::new);
            Self {
                path,
                max_bytes: max_bytes.max(4096),
                written,
                out,
            }
        }

        fn rotate_if_needed(&mut self, incoming: usize) {
            if self.written.saturating_add(incoming as u64) <= self.max_bytes {
                return;
            }
            if let Some(mut w) = self.out.take() {
                let _ = w.flush();
            }
            let backup = rotated_path(&self.path);
            self.written = 0;
            self.out = calibox_transport::rotate_private_log(&self.path, &backup)
                .ok()
                .map(BufWriter::new);
        }

        fn write_line(&mut self, line: &str) {
            let bytes = line.len() + 1;
            self.rotate_if_needed(bytes);
            if self.out.is_none() {
                self.out = calibox_transport::open_private_log(&self.path, false)
                    .ok()
                    .map(BufWriter::new);
            }
            if let Some(w) = self.out.as_mut()
                && w.write_all(line.as_bytes()).is_ok()
                && w.write_all(b"\n").is_ok()
                && w.flush().is_ok()
            {
                self.written = self.written.saturating_add(bytes as u64);
            }
        }
    }

    fn rotated_path(path: &Path) -> PathBuf {
        let mut s = path.as_os_str().to_os_string();
        s.push(".1");
        PathBuf::from(s)
    }

    struct RecorderSink {
        writer: Mutex<FileWriter>,
    }

    impl RecorderSink {
        fn write_line(&self, line: &str) {
            if let Ok(mut guard) = self.writer.lock() {
                guard.write_line(line);
            }
        }
    }

    fn sink() -> Option<&'static RecorderSink> {
        SINK.get_or_init(|| {
            let raw = std::env::var("CALIBOX_FLIGHT_RECORDER_PATH")
                .unwrap_or_else(|_| DEFAULT_PATH.to_string());
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("off") {
                return None;
            }
            let max_bytes = std::env::var("CALIBOX_FLIGHT_RECORDER_MAX_BYTES")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(DEFAULT_MAX_BYTES);
            let sink = RecorderSink {
                writer: Mutex::new(FileWriter::new(PathBuf::from(trimmed), max_bytes)),
            };
            let _ = std::thread::Builder::new()
                .name("flight-rec-health".into())
                .spawn(|| {
                    // Emit an initial baseline snapshot right after startup, then every 30s.
                    loop {
                        emit_health_snapshot();
                        std::thread::sleep(HEALTH_INTERVAL);
                    }
                });
            Some(sink)
        })
        .as_ref()
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn read_rss_kb() -> Option<u64> {
        let text = fs::read_to_string("/proc/self/status").ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                return rest.split_whitespace().next()?.parse().ok();
            }
        }
        None
    }

    fn read_fd_count() -> Option<u64> {
        let entries = fs::read_dir("/proc/self/fd").ok()?;
        Some(entries.count() as u64)
    }

    fn emit_health_snapshot() {
        let Some(sink) = SINK.get().and_then(|o| o.as_ref()) else {
            return;
        };
        let rss = read_rss_kb()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".into());
        let fds = read_fd_count()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".into());
        let line = format!(
            "{{\"kind\":\"health\",\"ts_ms\":{},\"rss_kb\":{},\"fds\":{},\"active_flows\":{},\"total_flows\":{},\"anomalies\":{},\"paths\":{{\"splice\":{},\"in_place\":{},\"fallback\":{},\"xudp\":{}}}}}",
            now_ms(),
            rss,
            fds,
            ACTIVE_FLOWS.load(Ordering::Relaxed),
            TOTAL_FLOWS.load(Ordering::Relaxed),
            ANOMALIES_WRITTEN.load(Ordering::Relaxed),
            PATH_SPLICE.load(Ordering::Relaxed),
            PATH_IN_PLACE.load(Ordering::Relaxed),
            PATH_FALLBACK.load(Ordering::Relaxed),
            PATH_XUDP.load(Ordering::Relaxed),
        );
        sink.write_line(&line);
    }

    fn escape_json(out: &mut String, s: &str) {
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    /// Safely extracts hex TLS `key_share` group IDs (`0x0033`) from a ClientHello record.
    pub(crate) fn extract_key_share_groups(data: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        let Some(rec) = data.get(5..) else {
            return out;
        };
        if data.first() != Some(&22) || rec.first() != Some(&1) || rec.len() < 39 {
            return out;
        }
        let mut pos = 4 + 2 + 32; // handshake hdr + legacy_version + random
        let Some(&sid_len) = rec.get(pos) else {
            return out;
        };
        pos += 1 + sid_len as usize;
        let Some(cs_bytes) = rec.get(pos..pos + 2) else {
            return out;
        };
        let cs_len = u16::from_be_bytes([cs_bytes[0], cs_bytes[1]]) as usize;
        pos += 2 + cs_len;
        let Some(&comp_len) = rec.get(pos) else {
            return out;
        };
        pos += 1 + comp_len as usize;
        let Some(ext_bytes) = rec.get(pos..pos + 2) else {
            return out;
        };
        let ext_len = u16::from_be_bytes([ext_bytes[0], ext_bytes[1]]) as usize;
        pos += 2;
        let ext_end = rec.len().min(pos.saturating_add(ext_len));
        while pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([rec[pos], rec[pos + 1]]);
            let elen = u16::from_be_bytes([rec[pos + 2], rec[pos + 3]]) as usize;
            pos += 4;
            let body_end = ext_end.min(pos.saturating_add(elen));
            if etype == 0x0033 && pos + 2 <= body_end {
                let ksl = u16::from_be_bytes([rec[pos], rec[pos + 1]]) as usize;
                let mut kp = pos + 2;
                let k_end = body_end.min(kp.saturating_add(ksl));
                while kp + 4 <= k_end && out.len() < 12 {
                    let grp = u16::from_be_bytes([rec[kp], rec[kp + 1]]);
                    let gkl = u16::from_be_bytes([rec[kp + 2], rec[kp + 3]]) as usize;
                    out.push(format!("0x{grp:04x}"));
                    kp = kp.saturating_add(4).saturating_add(gkl);
                }
                break;
            }
            pos = body_end;
        }
        out
    }

    pub(crate) struct FlowRecorder {
        id: u64,
        ts_ms: u64,
        started: Instant,
        proto: &'static str,
        host: String,
        port: u16,
        path: &'static str,
        ch_len: usize,
        ch_groups: Vec<String>,
        events: Vec<(u64, &'static str, String)>,
        up_bytes: u64,
        down_bytes: u64,
        anomalies: Vec<&'static str>,
        error: Option<String>,
        finished: bool,
    }

    impl FlowRecorder {
        fn new(proto: &'static str, host: &str, port: u16) -> Self {
            let _ = sink();
            TOTAL_FLOWS.fetch_add(1, Ordering::Relaxed);
            ACTIVE_FLOWS.fetch_add(1, Ordering::Relaxed);
            Self {
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                ts_ms: now_ms(),
                started: Instant::now(),
                proto,
                host: host.chars().take(128).collect(),
                port,
                path: "init",
                ch_len: 0,
                ch_groups: Vec::new(),
                events: Vec::new(),
                up_bytes: 0,
                down_bytes: 0,
                anomalies: Vec::new(),
                error: None,
                finished: false,
            }
        }

        pub(crate) fn new_tcp(host: &str, port: u16) -> Self {
            Self::new("tcp", host, port)
        }

        pub(crate) fn new_udp(host: &str, port: u16) -> Self {
            let mut r = Self::new("udp", host, port);
            r.set_path("xudp");
            r
        }

        pub(crate) fn set_path(&mut self, path: &'static str) {
            if self.path != path {
                self.path = path;
                match path {
                    "splice" => {
                        PATH_SPLICE.fetch_add(1, Ordering::Relaxed);
                    }
                    "in_place" => {
                        PATH_IN_PLACE.fetch_add(1, Ordering::Relaxed);
                    }
                    "fallback" => {
                        PATH_FALLBACK.fetch_add(1, Ordering::Relaxed);
                    }
                    "xudp" => {
                        PATH_XUDP.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        }

        pub(crate) fn set_client_hello(&mut self, hello: &[u8]) {
            self.ch_len = hello.len();
            self.ch_groups = extract_key_share_groups(hello);
        }

        pub(crate) fn event(&mut self, name: &'static str, detail: impl FnOnce() -> String) {
            if self.events.len() < MAX_EVENTS {
                let d: String = detail().chars().take(160).collect();
                self.events
                    .push((self.started.elapsed().as_millis() as u64, name, d));
            }
        }

        pub(crate) fn set_bytes(&mut self, up: u64, down: u64) {
            self.up_bytes = up;
            self.down_bytes = down;
        }

        pub(crate) fn flag(&mut self, anomaly: &'static str) {
            if !self.anomalies.contains(&anomaly) {
                self.anomalies.push(anomaly);
            }
        }

        pub(crate) fn set_error(&mut self, err: impl std::fmt::Display) {
            let msg: String = err.to_string().chars().take(240).collect();
            self.error = Some(msg);
            self.flag("error");
        }

        fn to_json_line(&self, dur_ms: u64) -> String {
            let mut s = String::with_capacity(256);
            let _ = write!(
                s,
                "{{\"kind\":\"anomaly\",\"id\":{},\"ts_ms\":{},\"dur_ms\":{},\"proto\":\"{}\",\"host\":",
                self.id, self.ts_ms, dur_ms, self.proto
            );
            escape_json(&mut s, &self.host);
            let _ = write!(
                s,
                ",\"port\":{},\"path\":\"{}\",\"ch_len\":{},\"ch_groups\":[",
                self.port, self.path, self.ch_len
            );
            for (i, g) in self.ch_groups.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                escape_json(&mut s, g);
            }
            let _ = write!(
                s,
                "],\"up_bytes\":{},\"down_bytes\":{},\"anomalies\":[",
                self.up_bytes, self.down_bytes
            );
            for (i, a) in self.anomalies.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                escape_json(&mut s, a);
            }
            s.push_str("],\"error\":");
            match &self.error {
                Some(e) => escape_json(&mut s, e),
                None => s.push_str("null"),
            }
            s.push_str(",\"events\":[");
            for (i, (t, name, detail)) in self.events.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                let _ = write!(s, "[{t},");
                escape_json(&mut s, name);
                s.push(',');
                escape_json(&mut s, detail);
                s.push(']');
            }
            s.push_str("]}");
            s
        }

        pub(crate) fn finish(&mut self) {
            if self.finished {
                return;
            }
            self.finished = true;
            ACTIVE_FLOWS.fetch_sub(1, Ordering::Relaxed);
            if self.proto == "tcp"
                && self.up_bytes > 0
                && self.down_bytes == 0
                && self.path == "splice"
            {
                self.flag("zero_down_bytes");
            }
            if self.anomalies.is_empty() && self.error.is_none() {
                return;
            }
            if let Some(sink) = sink() {
                ANOMALIES_WRITTEN.fetch_add(1, Ordering::Relaxed);
                sink.write_line(&self.to_json_line(self.started.elapsed().as_millis() as u64));
            }
        }
    }

    impl Drop for FlowRecorder {
        fn drop(&mut self) {
            self.finish();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sample_hello(group: u16, key_len: usize) -> Vec<u8> {
            let mut ks_entry = Vec::new();
            ks_entry.extend_from_slice(&group.to_be_bytes());
            ks_entry.extend_from_slice(&(key_len as u16).to_be_bytes());
            ks_entry.resize(ks_entry.len() + key_len, 0xaa);
            let mut ks = Vec::new();
            ks.extend_from_slice(&(ks_entry.len() as u16).to_be_bytes());
            ks.extend_from_slice(&ks_entry);
            let mut exts = Vec::new();
            exts.extend_from_slice(&0x0033u16.to_be_bytes());
            exts.extend_from_slice(&(ks.len() as u16).to_be_bytes());
            exts.extend_from_slice(&ks);
            let mut body = vec![3, 3];
            body.resize(2 + 32, 0x11);
            body.push(0); // sid len
            body.extend_from_slice(&2u16.to_be_bytes());
            body.extend_from_slice(&0x1301u16.to_be_bytes());
            body.push(1);
            body.push(0);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
            let mut hs = vec![1];
            let hl = body.len();
            hs.extend_from_slice(&[(hl >> 16) as u8, (hl >> 8) as u8, hl as u8]);
            hs.extend_from_slice(&body);
            let mut rec = vec![22, 3, 1];
            rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            rec.extend_from_slice(&hs);
            rec
        }

        #[test]
        fn extracts_key_share_groups_safely() {
            assert_eq!(
                extract_key_share_groups(&sample_hello(0x0018, 97)),
                vec!["0x0018"]
            );
            assert_eq!(
                extract_key_share_groups(&sample_hello(0x11ec, 1216)),
                vec!["0x11ec"]
            );
            assert!(extract_key_share_groups(&[]).is_empty());
            assert!(extract_key_share_groups(&[22, 3, 1, 0, 5, 1]).is_empty());
        }

        #[test]
        fn serializes_sanitized_anomaly_and_rotates() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("rec.jsonl");
            let mut w = FileWriter::new(path.clone(), 4096);
            let mut r = FlowRecorder::new_tcp("example.com", 443);
            r.set_path("splice");
            r.set_client_hello(&sample_hello(0x0018, 97));
            r.event("probe", || "kind=Incomplete".into());
            r.flag("splice_refused");
            let line = r.to_json_line(123);
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(v["host"], "example.com");
            assert_eq!(v["port"], 443);
            assert_eq!(v["ch_groups"][0], "0x0018");
            assert_eq!(v["anomalies"][0], "splice_refused");
            for _ in 0..40 {
                w.write_line(&line);
            }
            assert!(rotated_path(&path).exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::{PermissionsExt, symlink};
                assert_eq!(
                    fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                assert_eq!(
                    fs::symlink_metadata(rotated_path(&path))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
                let target = dir.path().join("target.txt");
                fs::write(&target, b"stay").unwrap();
                let linked = dir.path().join("linked.jsonl");
                symlink(&target, &linked).unwrap();
                let mut bad = FileWriter::new(linked, 4096);
                bad.write_line(&line);
                assert!(bad.out.is_none());
                assert_eq!(fs::read(&target).unwrap(), b"stay");
            }
            // Prevent writing to global sink in unit test.
            r.finished = true;
            ACTIVE_FLOWS.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub(crate) use imp::FlowRecorder;

#[cfg(all(test, unix))]
mod private_log_tests {
    use std::io::Write as _;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn flight_recorder_log_enforces_private_mode_and_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("calibox-flight-recorder.jsonl");

        // 1. Fresh exclusive creation sets 0600 permissions.
        {
            let mut f = calibox_transport::open_private_log(&log_path, false).unwrap();
            f.write_all(b"{\"ok\":true}\n").unwrap();
        }
        assert_eq!(
            std::fs::symlink_metadata(&log_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // 2. Reopening a permissive 0644 file tightens permissions back to 0600.
        std::fs::set_permissions(&log_path, PermissionsExt::from_mode(0o644)).unwrap();
        {
            let _f = calibox_transport::open_private_log(&log_path, false).unwrap();
        }
        assert_eq!(
            std::fs::symlink_metadata(&log_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // 3. Pre-existing symlink at target or rotated backup is rejected without touching target.
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        let link_log = dir.path().join("linked.jsonl");
        symlink(&victim, &link_log).unwrap();
        assert!(calibox_transport::open_private_log(&link_log, false).is_err());
        assert!(calibox_transport::open_private_log(&link_log, true).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");

        let backup_link = dir.path().join("calibox-flight-recorder.jsonl.1");
        symlink(&victim, &backup_link).unwrap();
        assert!(calibox_transport::rotate_private_log(&log_path, &backup_link).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }
}
