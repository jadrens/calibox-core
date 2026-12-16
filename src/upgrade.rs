use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Client, Url, redirect::Policy};

use sha2::{Digest, Sha256};
use tempfile::{Builder, NamedTempFile};
use zip::ZipArchive;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

const MAX_CORE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_GEO_BYTES: u64 = 64 * 1024 * 1024;
const MAX_UI_ZIP_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UI_UNPACKED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_UI_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UI_ENTRIES: usize = 4096;

use calibox_config::{Artifact, Updates};

pub(crate) trait Upgrade {
    async fn apply(&self, kind: &str, data_dir: &Path, ui_dir: Option<&Path>) -> Result<()>;
    async fn apply_core_to(&self, target_exe: &Path) -> Result<()>;
    async fn apply_geo(&self, data_dir: &Path) -> Result<()>;
    async fn apply_ui(&self, data_dir: &Path, ui_dir: &Path) -> Result<()>;
}

pub(crate) fn validate(config: &Updates) -> Result<()> {
    anyhow::ensure!(
        config.geoip.is_some() == config.geosite.is_some(),
        "updates require both geoip and geosite"
    );
    for artifact in [&config.core, &config.geoip, &config.geosite, &config.ui]
        .into_iter()
        .flatten()
    {
        validate_url(&artifact.url).map_err(|_| anyhow!("invalid update source"))?;
        parse_sha256(&artifact.sha256).map_err(|_| anyhow!("invalid update digest"))?;
    }
    Ok(())
}
impl Upgrade for Updates {
    async fn apply(&self, kind: &str, data_dir: &Path, ui_dir: Option<&Path>) -> Result<()> {
        match kind {
            "core" => {
                let exe = std::env::current_exe().context("resolve current executable")?;
                let target = fs::canonicalize(&exe).unwrap_or(exe);
                self.apply_core_to(&target).await
            }
            "geo" => self.apply_geo(data_dir).await,
            "ui" => {
                let dir = ui_dir.context("ui_dir is required for ui upgrade")?;
                self.apply_ui(data_dir, dir).await
            }
            other => bail!("unsupported upgrade kind: {other}"),
        }
    }

    async fn apply_core_to(&self, target_exe: &Path) -> Result<()> {
        let artifact = self
            .core
            .as_ref()
            .context("core update is not configured")?;
        let parent = target_exe
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("core executable has no parent directory")?;
        let client = build_client()?;
        let tmp = download_verified(&client, artifact, MAX_CORE_BYTES, parent).await?;
        verify_platform_binary(tmp.path())?;
        set_executable_permissions(tmp.path())?;
        replace_executable(tmp, target_exe)
    }

    async fn apply_geo(&self, data_dir: &Path) -> Result<()> {
        let geoip = self
            .geoip
            .as_ref()
            .context("geoip update is not configured")?;
        let geosite = self
            .geosite
            .as_ref()
            .context("geosite update is not configured")?;
        fs::create_dir_all(data_dir)
            .with_context(|| format!("create data_dir {}", data_dir.display()))?;

        let client = build_client()?;
        let (geoip_tmp, geosite_tmp) = tokio::try_join!(
            download_verified(&client, geoip, MAX_GEO_BYTES, data_dir),
            download_verified(&client, geosite, MAX_GEO_BYTES, data_dir),
        )?;

        replace_pair_with_rollback(
            data_dir,
            geoip_tmp,
            &geo_destination(data_dir, "geoip.dat")?,
            geosite_tmp,
            &geo_destination(data_dir, "geosite.dat")?,
        )
    }

    async fn apply_ui(&self, data_dir: &Path, ui_dir: &Path) -> Result<()> {
        let artifact = self.ui.as_ref().context("ui update is not configured")?;
        let parent = validate_ui_dir(data_dir, ui_dir)?;
        fs::create_dir_all(&parent)
            .with_context(|| format!("create ui parent dir {}", parent.display()))?;

        let client = build_client()?;
        let zip_tmp = download_verified(&client, artifact, MAX_UI_ZIP_BYTES, &parent).await?;
        let staging = Builder::new()
            .prefix(".ui-staging-")
            .tempdir_in(&parent)
            .context("create ui staging dir")?;
        let staging_path = staging.path().to_path_buf();

        tokio::task::spawn_blocking(move || {
            let mut file = zip_tmp.into_file();
            file.rewind().context("rewind ui zip")?;
            unpack_zip_safely(
                file,
                &staging_path,
                MAX_UI_ENTRIES,
                MAX_UI_FILE_BYTES,
                MAX_UI_UNPACKED_BYTES,
            )
        })
        .await
        .context("ui unpack task failed")??;

        let staging_path = staging.keep();
        replace_dir_with_rollback(&parent, staging_path, ui_dir)
    }
}

// The route loader accepts mixed-case filenames. Reuse the installed spelling.
fn geo_destination(dir: &Path, name: &str) -> Result<PathBuf> {
    let mut found = None;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name().eq_ignore_ascii_case(name) {
            anyhow::ensure!(
                found.is_none() && entry.file_type()?.is_file(),
                "ambiguous or invalid Geo destination"
            );
            found = Some(entry.path());
        }
    }
    Ok(found.unwrap_or_else(|| dir.join(name)))
}

fn build_client() -> Result<Client> {
    Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .context("build http client")
}

fn validate_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).context("invalid update url")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("credentials in update url are not allowed");
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .context("update url missing host")?;

    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback_host(host) => Ok(url),
        "http" => bail!("plain http is only allowed for loopback hosts"),
        scheme => bail!("unsupported url scheme: {scheme}"),
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    stripped
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn parse_sha256(hex_str: &str) -> Result<[u8; 32]> {
    let s = hex_str.trim().as_bytes();
    if s.len() != 64 {
        bail!("sha256 must be 64 hex characters");
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(s[i * 2])?;
        let lo = decode_hex_nibble(s[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex character in sha256"),
    }
}

async fn download_verified(
    client: &Client,
    artifact: &Artifact,
    max_bytes: u64,
    temp_dir: &Path,
) -> Result<NamedTempFile> {
    let url = validate_url(&artifact.url)?;
    let expected = parse_sha256(&artifact.sha256)?;

    let mut resp = client
        .get(url)
        .send()
        .await
        .context("send download request")?;
    let status = resp.status();
    if !status.is_success() {
        bail!("download failed with status {status}");
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes
    {
        bail!("download size {len} exceeds limit {max_bytes}");
    }

    let mut tmp = NamedTempFile::new_in(temp_dir).context("create temp file")?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;

    while let Some(chunk) = resp.chunk().await.context("read download chunk")? {
        total = total
            .checked_add(chunk.len() as u64)
            .context("download size overflow")?;
        if total > max_bytes {
            bail!("download exceeded limit {max_bytes}");
        }
        hasher.update(&chunk);
        tmp.as_file_mut()
            .write_all(&chunk)
            .context("write temp file")?;
    }

    if total == 0 {
        bail!("downloaded file is empty");
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if actual != expected {
        bail!("sha256 mismatch");
    }
    tmp.as_file().sync_all().context("sync temp file")?;
    Ok(tmp)
}

fn verify_platform_binary(path: &Path) -> Result<()> {
    let mut file = File::open(path).context("open downloaded core binary")?;
    let mut header = [0u8; 64];
    let n = file.read(&mut header).context("read core binary header")?;
    if !is_valid_platform_header(&header[..n]) {
        bail!("downloaded core binary does not match current platform");
    }
    Ok(())
}

fn is_valid_platform_header(header: &[u8]) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let Ok(mut running) = File::open("/proc/self/exe") else {
            return false;
        };
        let mut native = [0u8; 20];
        running.read_exact(&mut native).is_ok()
            && header.len() >= 64
            && &header[..4] == b"\x7fELF"
            && header[4..7] == native[4..7]
            && header[18..20] == native[18..20]
            && matches!(u16::from_ne_bytes([header[16], header[17]]), 2 | 3)
    }
    #[cfg(target_os = "macos")]
    {
        if header.len() < 4 {
            return false;
        }
        matches!(
            &header[..4],
            [0xcf, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xce]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
        )
    }
    #[cfg(target_os = "windows")]
    {
        header.len() >= 2 && &header[..2] == b"MZ"
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        !header.is_empty()
    }
}

#[cfg(unix)]
fn set_executable_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .context("set executable permissions")
}

#[cfg(not(unix))]
fn set_executable_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn replace_executable(tmp: NamedTempFile, target: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        tmp.persist(target)
            .map_err(|e| anyhow!("replace executable {}: {}", target.display(), e.error))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let parent = target
            .parent()
            .context("core executable has no parent directory")?;
        let backup = reserve_sibling_path(parent, ".core-backup-")?;
        let had_target = target.exists();
        if had_target {
            fs::rename(target, &backup).context("backup current executable")?;
        }
        match tmp.persist(target) {
            Ok(_) => {
                if had_target {
                    let _ = fs::remove_file(&backup);
                }
                Ok(())
            }
            Err(e) => {
                if had_target {
                    let _ = fs::rename(&backup, target);
                }
                Err(anyhow!(
                    "replace executable {}: {}",
                    target.display(),
                    e.error
                ))
            }
        }
    }
}

fn replace_pair_with_rollback(
    dir: &Path,
    first_tmp: NamedTempFile,
    first_dst: &Path,
    second_tmp: NamedTempFile,
    second_dst: &Path,
) -> Result<()> {
    let first_had_orig = first_dst.exists();
    let first_bak = if first_had_orig {
        let bak = reserve_sibling_path(dir, ".geo-bak-")?;
        fs::rename(first_dst, &bak).with_context(|| format!("backup {}", first_dst.display()))?;
        Some(bak)
    } else {
        None
    };

    if let Err(e) = first_tmp.persist(first_dst) {
        if let Some(bak) = &first_bak {
            let _ = fs::rename(bak, first_dst);
        }
        return Err(anyhow!("replace {}: {}", first_dst.display(), e.error));
    }

    if let Err(e) = second_tmp.persist(second_dst) {
        if let Some(bak) = &first_bak {
            let _ = fs::rename(bak, first_dst);
        } else {
            let _ = fs::remove_file(first_dst);
        }
        return Err(anyhow!("replace {}: {}", second_dst.display(), e.error));
    }

    if let Some(bak) = first_bak {
        let _ = fs::remove_file(bak);
    }
    Ok(())
}

fn validate_ui_dir(data_dir: &Path, ui_dir: &Path) -> Result<PathBuf> {
    if ui_dir.as_os_str().is_empty() {
        bail!("ui_dir cannot be empty");
    }
    if ui_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("ui_dir must not contain '..'");
    }
    if ui_dir.file_name().is_none() {
        bail!("ui_dir must not be a root directory");
    }
    let parent = ui_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("ui_dir must have a parent directory")?;

    let norm_data = normalize_path(data_dir);
    let norm_ui = normalize_path(ui_dir);
    if norm_ui == norm_data || norm_data.starts_with(&norm_ui) {
        bail!("ui_dir must be a dedicated directory distinct from data_dir");
    }

    if let Ok(meta) = fs::symlink_metadata(ui_dir) {
        if meta.file_type().is_symlink() {
            bail!("ui_dir must not be a symlink");
        }
        if !meta.is_dir() {
            bail!("ui_dir exists and is not a directory");
        }
    }
    Ok(parent.to_path_buf())
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut cur = path;
    let mut tail = Vec::new();
    let base = loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            break canon;
        }
        match (cur.file_name(), cur.parent()) {
            (Some(name), Some(parent)) if !parent.as_os_str().is_empty() => {
                tail.push(name.to_os_string());
                cur = parent;
            }
            _ => {
                let mut out = PathBuf::new();
                for comp in cur.components() {
                    if !matches!(comp, Component::CurDir) {
                        out.push(comp.as_os_str());
                    }
                }
                break out;
            }
        }
    };
    let mut out = base;
    for name in tail.into_iter().rev() {
        out.push(name);
    }
    out
}

fn unpack_zip_safely<R: Read + Seek>(
    reader: R,
    staging_dir: &Path,
    max_entries: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
) -> Result<()> {
    let mut archive = ZipArchive::new(reader).context("open ui zip archive")?;
    if archive.is_empty() {
        bail!("ui zip archive is empty");
    }
    if archive.len() > max_entries {
        bail!(
            "ui zip has too many entries ({} > {max_entries})",
            archive.len()
        );
    }

    let mut total_written: u64 = 0;
    let mut buf = [0u8; 8192];

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).context("read zip entry")?;
        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170000) == 0o120000)
        {
            bail!("symlinks in ui zip are not allowed");
        }
        let raw_name = entry.name().to_owned();
        if raw_name.contains('\\') || raw_name.contains('\0') {
            bail!("unsafe path in ui zip: {raw_name}");
        }
        let rel = entry
            .enclosed_name()
            .filter(|p| {
                !p.as_os_str().is_empty()
                    && p.components().all(|c| matches!(c, Component::Normal(_)))
            })
            .ok_or_else(|| anyhow!("unsafe path in ui zip: {raw_name}"))?;

        let out_path = staging_dir.join(rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)
                .with_context(|| format!("create dir {}", out_path.display()))?;
            continue;
        }

        if entry.size() > max_file_bytes {
            bail!("ui zip entry {raw_name} exceeds file size limit");
        }
        if let Some(p) = out_path.parent() {
            fs::create_dir_all(p)?;
        }
        let mut out_file =
            File::create(&out_path).with_context(|| format!("create {}", out_path.display()))?;
        let mut entry_written: u64 = 0;
        loop {
            let n = entry.read(&mut buf).context("decompress ui zip entry")?;
            if n == 0 {
                break;
            }
            let n64 = n as u64;
            entry_written = entry_written
                .checked_add(n64)
                .context("ui file size overflow")?;
            total_written = total_written
                .checked_add(n64)
                .context("ui total size overflow")?;
            if entry_written > max_file_bytes {
                bail!("ui zip entry {raw_name} exceeded max file size");
            }
            if total_written > max_total_bytes {
                bail!("ui zip exceeded max unpacked size");
            }
            out_file.write_all(&buf[..n]).context("write ui file")?;
        }
    }
    Ok(())
}

fn replace_dir_with_rollback(parent: &Path, staging: PathBuf, ui_dir: &Path) -> Result<()> {
    let backup = if ui_dir.exists() {
        let bak = reserve_sibling_path(parent, ".ui-backup-")?;
        if let Err(e) = fs::rename(ui_dir, &bak) {
            let _ = fs::remove_dir_all(&staging);
            return Err(anyhow!("backup ui_dir {}: {e}", ui_dir.display()));
        }
        Some(bak)
    } else {
        None
    };

    if let Err(e) = fs::rename(&staging, ui_dir) {
        let _ = fs::remove_dir_all(&staging);
        if let Some(bak) = &backup {
            let _ = fs::rename(bak, ui_dir);
        }
        return Err(anyhow!("replace ui_dir {}: {e}", ui_dir.display()));
    }

    if let Some(bak) = backup {
        let _ = fs::remove_dir_all(bak);
    }
    Ok(())
}

fn reserve_sibling_path(parent: &Path, prefix: &str) -> Result<PathBuf> {
    let tmp = Builder::new()
        .prefix(prefix)
        .tempfile_in(parent)
        .context("reserve sibling path")?;
    let path = tmp.into_temp_path();
    let buf = path.to_path_buf();
    path.close().map_err(io::Error::other)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    #[derive(Clone)]
    struct MockResp {
        status: &'static str,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    }

    async fn spawn_server(routes: HashMap<String, MockResp>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = Arc::new(routes);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let resp = routes.get(path).cloned().unwrap_or(MockResp {
                        status: "404 Not Found",
                        headers: vec![],
                        body: b"not found".to_vec(),
                    });
                    let mut head = format!(
                        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp.status,
                        resp.body.len()
                    );
                    for (k, v) in resp.headers {
                        head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&resp.body).await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn sha256_hex(data: &[u8]) -> String {
        let digest = Sha256::digest(data);
        let mut s = String::with_capacity(64);
        for b in digest {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn valid_platform_bytes() -> Vec<u8> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut v = vec![0; 64];
            File::open("/proc/self/exe")
                .unwrap()
                .read_exact(&mut v)
                .unwrap();
            v
        }
        #[cfg(target_os = "macos")]
        {
            let mut v = vec![0xcf, 0xfa, 0xed, 0xfe];
            v.extend_from_slice(&[0u8; 64]);
            v
        }
        #[cfg(target_os = "windows")]
        {
            let mut v = b"MZ".to_vec();
            v.extend_from_slice(&[0u8; 64]);
            v
        }
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, content) in entries {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(content).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn make_symlink_zip(name: &str, target: &str) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            writer
                .add_symlink(name, target, SimpleFileOptions::default())
                .unwrap();
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn url_and_sha256_validation() {
        assert!(validate_url("https://example.com/core.bin").is_ok());
        assert!(validate_url("http://127.0.0.1:8080/a").is_ok());
        assert!(validate_url("http://[::1]:8080/a").is_ok());
        assert!(validate_url("http://localhost:8080/a").is_ok());

        assert!(validate_url("http://example.com/a").is_err());
        assert!(validate_url("file:///etc/passwd").is_err());
        assert!(validate_url("https://user:pass@example.com/a").is_err());

        assert!(parse_sha256(&"a".repeat(64)).is_ok());
        assert!(parse_sha256("abcd").is_err());
        assert!(parse_sha256(&"z".repeat(64)).is_err());
    }

    #[tokio::test]
    async fn rejects_redirects_and_sha256_mismatch() {
        let mut routes = HashMap::new();
        routes.insert(
            "/redirect".into(),
            MockResp {
                status: "302 Found",
                headers: vec![("Location", "/real".into())],
                body: vec![],
            },
        );
        routes.insert(
            "/real".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: b"hello".to_vec(),
            },
        );
        let base = spawn_server(routes).await;
        let dir = tempfile::tempdir().unwrap();
        let client = build_client().unwrap();

        let redir = Artifact {
            url: format!("{base}/redirect"),
            sha256: sha256_hex(b"hello"),
        };
        assert!(
            download_verified(&client, &redir, 1024, dir.path())
                .await
                .is_err()
        );

        let bad_hash = Artifact {
            url: format!("{base}/real"),
            sha256: sha256_hex(b"other"),
        };
        assert!(
            download_verified(&client, &bad_hash, 1024, dir.path())
                .await
                .is_err()
        );

        let too_big = Artifact {
            url: format!("{base}/real"),
            sha256: sha256_hex(b"hello"),
        };
        assert!(
            download_verified(&client, &too_big, 4, dir.path())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn core_upgrade_verifies_platform_and_replaces_atomically() {
        let good = valid_platform_bytes();
        let bad = b"not-a-valid-binary".to_vec();
        let mut routes = HashMap::new();
        routes.insert(
            "/core-good".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: good.clone(),
            },
        );
        routes.insert(
            "/core-bad".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: bad.clone(),
            },
        );
        let base = spawn_server(routes).await;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("calibox-core");
        fs::write(&target, b"old-binary").unwrap();

        let bad_updates = Updates {
            core: Some(Artifact {
                url: format!("{base}/core-bad"),
                sha256: sha256_hex(&bad),
            }),
            ..Default::default()
        };
        assert!(bad_updates.apply_core_to(&target).await.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old-binary");

        let good_updates = Updates {
            core: Some(Artifact {
                url: format!("{base}/core-good"),
                sha256: sha256_hex(&good),
            }),
            ..Default::default()
        };
        good_updates.apply_core_to(&target).await.unwrap();
        assert_eq!(fs::read(&target).unwrap(), good);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[tokio::test]
    async fn geo_upgrade_replaces_both_and_rolls_back_on_error() {
        let ip_data = b"new-geoip-bytes".to_vec();
        let site_data = b"new-geosite-bytes".to_vec();
        let mut routes = HashMap::new();
        routes.insert(
            "/geoip.dat".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: ip_data.clone(),
            },
        );
        routes.insert(
            "/geosite.dat".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: site_data.clone(),
            },
        );
        let base = spawn_server(routes).await;

        let data_dir = tempfile::tempdir().unwrap();
        fs::write(data_dir.path().join("geoip.dat"), b"old-ip").unwrap();
        fs::write(data_dir.path().join("geosite.dat"), b"old-site").unwrap();

        let bad_geo = Updates {
            geoip: Some(Artifact {
                url: format!("{base}/geoip.dat"),
                sha256: sha256_hex(&ip_data),
            }),
            geosite: Some(Artifact {
                url: format!("{base}/geosite.dat"),
                sha256: sha256_hex(b"wrong"),
            }),
            ..Default::default()
        };
        assert!(bad_geo.apply("geo", data_dir.path(), None).await.is_err());
        assert_eq!(
            fs::read(data_dir.path().join("geoip.dat")).unwrap(),
            b"old-ip"
        );
        assert_eq!(
            fs::read(data_dir.path().join("geosite.dat")).unwrap(),
            b"old-site"
        );

        let ok_geo = Updates {
            geoip: Some(Artifact {
                url: format!("{base}/geoip.dat"),
                sha256: sha256_hex(&ip_data),
            }),
            geosite: Some(Artifact {
                url: format!("{base}/geosite.dat"),
                sha256: sha256_hex(&site_data),
            }),
            ..Default::default()
        };
        ok_geo.apply("geo", data_dir.path(), None).await.unwrap();
        assert_eq!(
            fs::read(data_dir.path().join("geoip.dat")).unwrap(),
            ip_data
        );
        assert_eq!(
            fs::read(data_dir.path().join("geosite.dat")).unwrap(),
            site_data
        );

        // Rollback when second replace fails (geosite.dat is a directory)
        let rb_dir = tempfile::tempdir().unwrap();
        fs::write(rb_dir.path().join("geoip.dat"), b"orig-ip").unwrap();
        fs::create_dir(rb_dir.path().join("geosite.dat")).unwrap();
        fs::write(rb_dir.path().join("geosite.dat/keep"), b"x").unwrap();
        assert!(ok_geo.apply("geo", rb_dir.path(), None).await.is_err());
        assert_eq!(
            fs::read(rb_dir.path().join("geoip.dat")).unwrap(),
            b"orig-ip"
        );
    }

    #[tokio::test]
    async fn ui_upgrade_replaces_safely_and_blocks_zip_attacks() {
        let good_zip = make_zip(&[
            ("index.html", b"<h1>v2</h1>"),
            ("assets/app.js", b"console.log(2);"),
        ]);
        let traversal_zip = make_zip(&[("../escape.txt", b"pwn")]);
        let symlink_zip = make_symlink_zip("link", "/etc/passwd");

        let mut routes = HashMap::new();
        routes.insert(
            "/ui-good.zip".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: good_zip.clone(),
            },
        );
        routes.insert(
            "/ui-traversal.zip".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: traversal_zip.clone(),
            },
        );
        routes.insert(
            "/ui-symlink.zip".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: symlink_zip.clone(),
            },
        );
        let base = spawn_server(routes).await;

        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        let ui_dir = root.path().join("ui");
        let unrelated = root.path().join("keep");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&ui_dir).unwrap();
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(ui_dir.join("index.html"), b"<h1>v1</h1>").unwrap();
        fs::write(unrelated.join("note.txt"), b"safe").unwrap();

        // Reject traversal and symlink without modifying ui_dir
        for (path, body) in [
            ("/ui-traversal.zip", &traversal_zip),
            ("/ui-symlink.zip", &symlink_zip),
        ] {
            let u = Updates {
                ui: Some(Artifact {
                    url: format!("{base}{path}"),
                    sha256: sha256_hex(body),
                }),
                ..Default::default()
            };
            assert!(u.apply("ui", &data_dir, Some(&ui_dir)).await.is_err());
            assert_eq!(fs::read(ui_dir.join("index.html")).unwrap(), b"<h1>v1</h1>");
        }

        // Reject zip bomb via unpacked size limit
        let bomb_payload = vec![0u8; 64 * 1024];
        let bomb_zip = make_zip(&[("bomb.bin", &bomb_payload)]);
        let bomb_stage = tempfile::tempdir().unwrap();
        assert!(
            unpack_zip_safely(Cursor::new(&bomb_zip), bomb_stage.path(), 10, 8192, 8192).is_err()
        );

        // Reject unsafe ui_dir (same as data_dir or parent of data_dir)
        let ok_ui = Updates {
            ui: Some(Artifact {
                url: format!("{base}/ui-good.zip"),
                sha256: sha256_hex(&good_zip),
            }),
            ..Default::default()
        };
        assert!(ok_ui.apply("ui", &data_dir, Some(&data_dir)).await.is_err());
        assert!(
            ok_ui
                .apply("ui", &data_dir, Some(root.path()))
                .await
                .is_err()
        );

        // Valid UI upgrade replaces ui_dir and leaves unrelated dirs untouched
        ok_ui.apply("ui", &data_dir, Some(&ui_dir)).await.unwrap();
        assert_eq!(fs::read(ui_dir.join("index.html")).unwrap(), b"<h1>v2</h1>");
        assert_eq!(
            fs::read(ui_dir.join("assets/app.js")).unwrap(),
            b"console.log(2);"
        );
        assert_eq!(fs::read(unrelated.join("note.txt")).unwrap(), b"safe");
    }

    #[tokio::test]
    async fn rejects_unknown_kind_and_missing_config() {
        let dir = tempfile::tempdir().unwrap();
        let empty = Updates::default();
        assert!(empty.apply("unknown", dir.path(), None).await.is_err());
        assert!(empty.apply("core", dir.path(), None).await.is_err());
        assert!(empty.apply("geo", dir.path(), None).await.is_err());
        assert!(empty.apply("ui", dir.path(), None).await.is_err());
    }
}
