use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Client, Url, redirect::Policy};
use std::sync::Arc;

use tempfile::{Builder, NamedTempFile};
use zip::ZipArchive;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);
const PREFLIGHT_CHECK_TIMEOUT: Duration = Duration::from_secs(15);

const MAX_CORE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_GEO_BYTES: u64 = 64 * 1024 * 1024;
const MAX_UI_ZIP_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UI_UNPACKED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_UI_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UI_ENTRIES: usize = 4096;

use calibox_config::{Artifact, Updates};
use calibox_route::GeoFileKind;

pub(crate) trait Upgrade {
    #[cfg_attr(not(test), allow(dead_code))]
    async fn apply(
        &self,
        kind: &str,
        data_dir: &Path,
        ui_dir: Option<&Path>,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool> {
        self.apply_checked(kind, data_dir, ui_dir, None, resolver)
            .await
    }
    async fn apply_checked(
        &self,
        kind: &str,
        data_dir: &Path,
        ui_dir: Option<&Path>,
        preflight_config: Option<&Path>,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool>;
    #[cfg_attr(not(test), allow(dead_code))]
    async fn apply_core_to(
        &self,
        target_exe: &Path,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool> {
        self.apply_core_to_checked(target_exe, None, resolver).await
    }
    async fn apply_core_to_checked(
        &self,
        target_exe: &Path,
        preflight: Option<(&Path, &Path)>,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool>;
    async fn apply_geo(
        &self,
        kind: &str,
        data_dir: &Path,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool>;
    async fn apply_ui(
        &self,
        data_dir: &Path,
        ui_dir: &Path,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool>;
}

/// The databases for rules: update name, file in the data directory, and format.
const GEO_FILES: [(&str, &str, GeoFileKind); 4] = [
    ("geoip", "geoip.dat", GeoFileKind::Ip),
    ("geosite", "geosite.dat", GeoFileKind::Site),
    ("geoapp", "geoapp.dat", GeoFileKind::App),
    ("asn", "ASN.mmdb", GeoFileKind::Asn),
];

/// The second address is for networks that block the first one.
const DEFAULT_GEO_URLS: [(&str, [&str; 2]); 4] = [
    (
        "geoip",
        [
            "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
        ],
    ),
    (
        "geosite",
        [
            "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
        ],
    ),
    (
        "geoapp",
        [
            "https://cdn.jsdelivr.net/gh/jadrens/geoapp@release/geoapp.dat",
            "https://raw.githubusercontent.com/jadrens/geoapp/release/geoapp.dat",
        ],
    ),
    (
        "asn",
        [
            "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/GeoLite2-ASN.mmdb",
            "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-ASN.mmdb",
        ],
    ),
];

/// Builds the engine and first downloads the databases that its rules need and that are missing.
pub(crate) fn build_engine(
    cfg: &calibox_config::Config,
    os: Arc<dyn crate::platform::Platform>,
    check: bool,
    previous: Option<&crate::engine::Engine>,
) -> Result<crate::engine::Engine> {
    let mut downloaded = Vec::new();
    loop {
        let error = match crate::engine::Engine::build(cfg, os.clone(), check, previous) {
            Ok(engine) => return Ok(engine),
            Err(error) => error,
        };
        let missing = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<calibox_route::MissingGeoFile>())
            .filter(|missing| !downloaded.contains(&missing.name));
        let Some(missing) = missing else {
            return Err(error);
        };
        fetch_missing_geo(
            missing,
            &cfg.config.updates,
            previous.map(|engine| &engine.dns),
        )
        .with_context(|| format!("{missing}, and the download failed"))?;
        downloaded.push(missing.name);
    }
}

/// Downloads a database that a rule needs, from the source in `updates` or else the default one.
/// Runs on its own thread, so that it can be called from inside and outside of a runtime.
fn fetch_missing_geo(
    missing: &calibox_route::MissingGeoFile,
    updates: &Updates,
    resolver: Option<&calibox_dns::Resolver>,
) -> Result<()> {
    let (kind, file, format) = GEO_FILES
        .into_iter()
        .find(|(_, file, _)| *file == missing.name)
        .context("unknown database")?;
    let own = updates.sources().find(|(name, _)| *name == kind);
    let sources: Vec<Artifact> = match own {
        Some((_, source)) => vec![source.clone()],
        None => DEFAULT_GEO_URLS
            .into_iter()
            .filter(|(name, _)| *name == kind)
            .flat_map(|(_, urls)| urls)
            .map(|url| Artifact {
                url: url.to_owned(),
                ..Default::default()
            })
            .collect(),
    };
    let fetch = async |resolver| {
        fs::create_dir_all(&missing.dir)?;
        let client = build_client(resolver)?;
        let mut result = Err(anyhow!("no source"));
        for source in &sources {
            log_progress(file, 0, 0);
            result = fetch_geo(&client, source, file, format, &missing.dir, true).await;
            match &result {
                Ok(_) => break,
                Err(error) => tracing::warn!(
                    file,
                    error = %format!("{error:#}"),
                    "database download failed"
                ),
            }
        }
        result?.persist(geo_destination(&missing.dir, file)?)?;
        tracing::info!("database installed file={file}");
        Ok(())
    };
    let handle = resolver.and_then(|_| tokio::runtime::Handle::try_current().ok());
    std::thread::scope(|scope| {
        scope
            .spawn(|| match handle {
                Some(handle) => handle.block_on(fetch(resolver)),
                None => tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(fetch(None)),
            })
            .join()
            .map_err(|_| anyhow!("database download panicked"))?
    })
}

/// The apps look for this line to show the progress. `total` is 0 if it is not known. The values are
/// in the message, because the log of the API leaves out fields that it does not know.
fn log_progress(file: &str, received: u64, total: u64) {
    tracing::info!("downloading a missing database file={file} received={received} total={total}");
}

/// Downloads a database next to its destination and checks it.
async fn fetch_geo(
    client: &Client,
    source: &Artifact,
    file: &'static str,
    format: GeoFileKind,
    data_dir: &Path,
    progress: bool,
) -> Result<NamedTempFile> {
    let progress = progress.then_some(file);
    let tmp = download(client, source, MAX_GEO_BYTES, data_dir, progress).await?;
    // A 200 response is not proof of geo data (mirror error pages, truncated bodies). Decode
    // every candidate before it can replace the installed file.
    tokio::task::spawn_blocking(move || {
        calibox_route::validate_geo_file(tmp.path(), format)
            .with_context(|| format!("downloaded {file} is not valid"))?;
        Ok(tmp)
    })
    .await
    .context("geo validation task failed")?
}

/// Whether an update changes what the router has loaded. `geo` stands for all databases.
pub(crate) fn is_geo(kind: &str) -> bool {
    kind == "geo" || GEO_FILES.iter().any(|(name, ..)| *name == kind)
}

pub(crate) fn validate(config: &Updates) -> Result<()> {
    for (_, artifact) in config.sources() {
        validate_url(&artifact.url).map_err(|_| anyhow!("invalid update source"))?;
    }
    Ok(())
}

pub(crate) fn initial_delay(
    kind: &str,
    interval: Duration,
    data_dir: &Path,
    ui_dir: Option<&Path>,
) -> Duration {
    let mtime = match kind {
        "core" => std::env::current_exe()
            .ok()
            .map(normalize_exe_path)
            .map(|p| fs::canonicalize(&p).unwrap_or(p))
            .and_then(|p| file_mtime(&p)),
        "ui" => ui_dir.and_then(nonempty_dir_mtime),
        _ => GEO_FILES
            .iter()
            .find(|(name, ..)| *name == kind)
            .and_then(|(_, file, _)| geo_destination(data_dir, file).ok())
            .and_then(|p| file_mtime(&p)),
    };
    let Some(modified) = mtime else {
        return Duration::ZERO;
    };
    let age = SystemTime::now()
        .duration_since(modified)
        .unwrap_or(Duration::ZERO);
    interval.saturating_sub(age)
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    let meta = fs::metadata(path).ok()?;
    meta.is_file().then(|| meta.modified().ok()).flatten()
}

fn nonempty_dir_mtime(path: &Path) -> Option<SystemTime> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let has_entry = fs::read_dir(path).ok()?.next().is_some();
    has_entry.then(|| meta.modified().ok()).flatten()
}

impl Upgrade for Updates {
    async fn apply_checked(
        &self,
        kind: &str,
        data_dir: &Path,
        ui_dir: Option<&Path>,
        preflight_config: Option<&Path>,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool> {
        match kind {
            "core" => {
                let exe = normalize_exe_path(
                    std::env::current_exe().context("resolve current executable")?,
                );
                let target = fs::canonicalize(&exe).unwrap_or(exe);
                let preflight = preflight_config.map(|cfg| (data_dir, cfg));
                self.apply_core_to_checked(&target, preflight, resolver)
                    .await
            }
            geo if is_geo(geo) => self.apply_geo(geo, data_dir, resolver).await,
            "ui" => {
                let dir = ui_dir.context("ui_dir is required for ui upgrade")?;
                self.apply_ui(data_dir, dir, resolver).await
            }
            other => bail!("unsupported upgrade kind: {other}"),
        }
    }

    async fn apply_core_to_checked(
        &self,
        target_exe: &Path,
        preflight: Option<(&Path, &Path)>,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool> {
        let artifact = self
            .core
            .as_ref()
            .context("core update is not configured")?;
        let parent = target_exe
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("core executable has no parent directory")?;
        let client = build_client(resolver)?;
        let tmp = download(&client, artifact, MAX_CORE_BYTES, parent, None).await?;
        verify_platform_binary(tmp.path())?;
        if files_identical(tmp.path(), target_exe) && has_executable_permissions(target_exe) {
            return Ok(false);
        }
        set_executable_permissions(tmp.path())?;
        // Close the writable File handle before spawning `--check` to avoid ETXTBSY on Linux.
        let staged = tmp.into_temp_path();
        if let Some((data_dir, config_path)) = preflight {
            verify_staged_core_config(&staged, data_dir, config_path).await?;
        }
        replace_executable_path(staged, target_exe)?;
        Ok(true)
    }

    async fn apply_geo(
        &self,
        kind: &str,
        data_dir: &Path,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool> {
        let files: Vec<_> = self
            .sources()
            .filter(|(name, _)| kind == "geo" || *name == kind)
            .filter_map(|(name, artifact)| {
                let (_, file, format) = GEO_FILES.into_iter().find(|(n, ..)| *n == name)?;
                Some((artifact, file, format))
            })
            .collect();
        anyhow::ensure!(!files.is_empty(), "{kind} update is not configured");
        fs::create_dir_all(data_dir)
            .with_context(|| format!("create data_dir {}", data_dir.display()))?;

        let client = build_client(resolver)?;
        let downloads = files.into_iter().map(|(artifact, file, format)| {
            let client = &client;
            async move {
                let tmp = fetch_geo(client, artifact, file, format, data_dir, false).await?;
                anyhow::Ok((tmp, file))
            }
        });
        let mut changed = Vec::new();
        for (tmp, file) in futures_util::future::try_join_all(downloads).await? {
            let destination = geo_destination(data_dir, file)?;
            if !files_identical(tmp.path(), &destination) {
                changed.push((tmp, destination));
            }
        }
        if changed.is_empty() {
            return Ok(false);
        }

        let snapshot = GeoSnapshot::take(data_dir)?;
        for (tmp, destination) in changed {
            if let Err(error) = tmp.persist(&destination) {
                snapshot.restore()?;
                bail!("replace {}: {}", destination.display(), error.error);
            }
        }
        Ok(true)
    }

    async fn apply_ui(
        &self,
        data_dir: &Path,
        ui_dir: &Path,
        resolver: Option<&calibox_dns::Resolver>,
    ) -> Result<bool> {
        let artifact = self.ui.as_ref().context("ui update is not configured")?;
        let ui_dir = lexical_normalize(ui_dir);
        let parent = validate_ui_dir(data_dir, &ui_dir)?;
        fs::create_dir_all(&parent)
            .with_context(|| format!("create ui parent dir {}", parent.display()))?;

        let client = build_client(resolver)?;
        let zip_tmp = download(&client, artifact, MAX_UI_ZIP_BYTES, &parent, None).await?;
        let staging = Builder::new()
            .prefix(".ui-staging-")
            .tempdir_in(&parent)
            .context("create ui staging dir")?;
        let staging_path = staging.path().to_path_buf();
        let ui_dir_check = ui_dir.clone();

        let unchanged = tokio::task::spawn_blocking(move || -> Result<bool> {
            let mut file = zip_tmp.into_file();
            file.rewind().context("rewind ui zip")?;
            unpack_zip_safely(
                file,
                &staging_path,
                MAX_UI_ENTRIES,
                MAX_UI_FILE_BYTES,
                MAX_UI_UNPACKED_BYTES,
            )?;
            Ok(dirs_identical(&staging_path, &ui_dir_check))
        })
        .await
        .context("ui unpack task failed")??;

        if unchanged {
            return Ok(false);
        }

        let staging_path = staging.keep();
        replace_dir_with_rollback(&parent, staging_path, &ui_dir)?;
        Ok(true)
    }
}

/// The installed geo files as they were before an update, kept so the update can be undone
/// when the router refuses to load the new data. Dropping removes the backups.
pub(crate) struct GeoSnapshot {
    // (installed path, backup of the previous content if there was one)
    files: Vec<(PathBuf, Option<PathBuf>)>,
}

impl GeoSnapshot {
    pub(crate) fn take(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir)
            .with_context(|| format!("create data_dir {}", data_dir.display()))?;
        let mut snapshot = Self { files: Vec::new() };
        for (_, name, _) in GEO_FILES {
            let dst = geo_destination(data_dir, name)?;
            let backup = if dst.is_file() {
                let bak = reserve_sibling_path(data_dir, ".geo-prev-")?;
                // The update replaces by rename, so a hard link keeps the old content for free.
                if fs::hard_link(&dst, &bak).is_err() {
                    fs::copy(&dst, &bak).with_context(|| format!("backup {}", dst.display()))?;
                }
                Some(bak)
            } else {
                None
            };
            snapshot.files.push((dst, backup));
        }
        Ok(snapshot)
    }

    /// Put the previous files back, removing files that did not exist before.
    pub(crate) fn restore(mut self) -> Result<()> {
        let mut result = Ok(());
        for (dst, backup) in self.files.drain(..) {
            let step = match backup {
                Some(bak) => {
                    let step = fs::rename(&bak, &dst);
                    if step.is_ok() {
                        // Renaming between links to the same unchanged file does nothing.
                        let _ = fs::remove_file(&bak);
                    }
                    step
                }
                None => match fs::remove_file(&dst) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
                    _ => Ok(()),
                },
            };
            if let Err(error) = step {
                result = Err(anyhow!("restore {}: {error}", dst.display()));
            }
        }
        result
    }
}

impl Drop for GeoSnapshot {
    fn drop(&mut self) {
        for (_, backup) in &self.files {
            if let Some(bak) = backup {
                let _ = fs::remove_file(bak);
            }
        }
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

struct UpdateDnsResolver(calibox_dns::Resolver);

impl reqwest::dns::Resolve for UpdateDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.0.clone();
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let addrs = resolver
                .update_addresses(&host, 0)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn normalize_exe_path(path: PathBuf) -> PathBuf {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Some(s) = path.to_str()
            && let Some(stripped) = s.strip_suffix(" (deleted)")
            && !stripped.is_empty()
        {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn build_client(resolver: Option<&calibox_dns::Resolver>) -> Result<Client> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error("too many redirects");
            }
            if let Err(err) = validate_url(attempt.url().as_str()) {
                return attempt.error(err);
            }
            attempt.follow()
        }))
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(REQUEST_TIMEOUT);
    if let Some(resolver) = resolver {
        builder = builder.dns_resolver(Arc::new(UpdateDnsResolver(resolver.clone())));
    }
    #[cfg(test)]
    {
        builder = builder.add_root_certificate(tests::test_ca_cert());
    }
    builder.build().context("build http client")
}

fn validate_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).context("invalid update url")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("credentials in update url are not allowed");
    }
    url.host_str()
        .filter(|h| !h.is_empty())
        .context("update url missing host")?;

    match url.scheme() {
        "https" => Ok(url),
        "http" => bail!("plain http is not allowed for updates"),
        scheme => bail!("unsupported url scheme: {scheme}"),
    }
}

async fn download(
    client: &Client,
    artifact: &Artifact,
    max_bytes: u64,
    temp_dir: &Path,
    progress: Option<&str>,
) -> Result<NamedTempFile> {
    let url = validate_url(&artifact.url)?;

    let mut resp = client
        .get(url)
        .send()
        .await
        .context("send download request")?;
    validate_url(resp.url().as_str())?;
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
    let size = resp.content_length().unwrap_or(0);
    let mut total: u64 = 0;
    let mut logged = std::time::Instant::now();

    while let Some(chunk) = resp.chunk().await.context("read download chunk")? {
        total = total
            .checked_add(chunk.len() as u64)
            .context("download size overflow")?;
        if total > max_bytes {
            bail!("download exceeded limit {max_bytes}");
        }
        tmp.as_file_mut()
            .write_all(&chunk)
            .context("write temp file")?;
        if let Some(file) = progress
            && logged.elapsed() >= Duration::from_secs(1)
        {
            logged = std::time::Instant::now();
            log_progress(file, total, size);
        }
    }

    if total == 0 {
        bail!("downloaded file is empty");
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

#[cfg(unix)]
fn has_executable_permissions(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| (m.permissions().mode() & 0o777) == 0o755)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn has_executable_permissions(path: &Path) -> bool {
    path.is_file()
}

fn files_identical(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) else {
        return false;
    };
    if !ma.is_file() || !mb.is_file() || ma.len() != mb.len() {
        return false;
    }
    let (Ok(mut fa), Ok(mut fb)) = (File::open(a), File::open(b)) else {
        return false;
    };
    let mut ba = [0u8; 16 * 1024];
    let mut bb = [0u8; 16 * 1024];
    loop {
        let Ok(na) = fa.read(&mut ba) else {
            return false;
        };
        if na == 0 {
            return true;
        }
        if fb.read_exact(&mut bb[..na]).is_err() || ba[..na] != bb[..na] {
            return false;
        }
    }
}

fn collect_dir_entries(root: &Path, cur: &Path, out: &mut Vec<(PathBuf, bool)>) -> bool {
    let Ok(rd) = fs::read_dir(cur) else {
        return false;
    };
    for entry in rd {
        let Ok(entry) = entry else {
            return false;
        };
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        if ft.is_symlink() {
            return false;
        }
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(root) else {
            return false;
        };
        if ft.is_dir() {
            out.push((rel.to_path_buf(), true));
            if !collect_dir_entries(root, &path, out) {
                return false;
            }
        } else if ft.is_file() {
            out.push((rel.to_path_buf(), false));
        } else {
            return false;
        }
    }
    true
}

fn dirs_identical(a: &Path, b: &Path) -> bool {
    if !a.is_dir() || !b.is_dir() {
        return false;
    }
    let mut ea = Vec::new();
    let mut eb = Vec::new();
    if !collect_dir_entries(a, a, &mut ea) || !collect_dir_entries(b, b, &mut eb) {
        return false;
    }
    ea.sort_unstable();
    eb.sort_unstable();
    if ea != eb {
        return false;
    }
    ea.into_iter()
        .filter(|(_, is_dir)| !*is_dir)
        .all(|(rel, _)| files_identical(&a.join(&rel), &b.join(&rel)))
}

async fn verify_staged_core_config(
    staged_exe: &Path,
    data_dir: &Path,
    config_path: &Path,
) -> Result<()> {
    let mut cmd = tokio::process::Command::new(staged_exe);
    cmd.arg("--check")
        .arg("-d")
        .arg(data_dir)
        .arg("-c")
        .arg(config_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    for key in [
        "CALIBOX_TUN_FD",
        "CALIBOX_PROTECT_SOCKET",
        "CALIBOX_OWNER_SOCKET",
        "CALIBOX_PREPARE_INPUT",
        "CALIBOX_SYNC_SELECTIONS",
        "CALIBOX_BRIDGE_CAPS",
        "NOTIFY_SOCKET",
    ] {
        cmd.env_remove(key);
    }
    let output = tokio::time::timeout(PREFLIGHT_CHECK_TIMEOUT, cmd.output())
        .await
        .context("staged core --check preflight timed out")?
        .context("failed to execute staged core --check preflight")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        bail!(
            "staged core binary rejected current configuration ({}): {}",
            output.status,
            detail
        );
    }
    Ok(())
}

fn replace_executable_path(staged: tempfile::TempPath, target: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        staged
            .persist(target)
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
        match staged.persist(target) {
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

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

fn validate_ui_dir(data_dir: &Path, ui_dir: &Path) -> Result<PathBuf> {
    if ui_dir.as_os_str().is_empty() {
        bail!("ui_dir cannot be empty");
    }
    let norm_ui_lex = lexical_normalize(ui_dir);
    if norm_ui_lex.file_name().is_none() {
        bail!("ui_dir must not be a root directory");
    }
    let parent = norm_ui_lex
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("ui_dir must have a parent directory")?;

    let norm_data = normalize_path(&lexical_normalize(data_dir));
    let norm_ui = normalize_path(&norm_ui_lex);
    if norm_ui == norm_data || norm_data.starts_with(&norm_ui) {
        bail!("ui_dir must be a dedicated directory distinct from data_dir");
    }

    if let Ok(meta) = fs::symlink_metadata(&norm_ui_lex) {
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
    use std::net::IpAddr;
    use std::sync::{Arc, OnceLock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn test_tls() -> &'static (Vec<u8>, Arc<rustls::ServerConfig>) {
        static TLS: OnceLock<(Vec<u8>, Arc<rustls::ServerConfig>)> = OnceLock::new();
        TLS.get_or_init(|| {
            let ca_key = rcgen::KeyPair::generate().unwrap();
            let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();

            let leaf_key = rcgen::KeyPair::generate().unwrap();
            let leaf_params = rcgen::CertificateParams::new(vec![
                "127.0.0.1".into(),
                "localhost".into(),
                "update.invalid".into(),
            ])
            .unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
            );
            let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_cert.der().clone()], key_der)
                .unwrap();
            (ca_cert.der().to_vec(), Arc::new(server_cfg))
        })
    }

    pub(super) fn test_ca_cert() -> reqwest::Certificate {
        reqwest::Certificate::from_der(&test_tls().0).unwrap()
    }

    #[derive(Clone)]
    struct MockResp {
        status: &'static str,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    }

    async fn spawn_server(routes: HashMap<String, MockResp>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::clone(&test_tls().1));
        let routes = Arc::new(routes);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let routes = Arc::clone(&routes);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut sock) = acceptor.accept(tcp).await else {
                        return;
                    };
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
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("https://{addr}")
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
    fn url_validation() {
        assert!(validate_url("https://example.com/core.bin").is_ok());
        assert!(validate_url("http://127.0.0.1:8080/a").is_err());
        assert!(validate_url("http://[::1]:8080/a").is_err());
        assert!(validate_url("http://localhost:8080/a").is_err());

        assert!(validate_url("http://example.com/a").is_err());
        assert!(validate_url("file:///etc/passwd").is_err());
        assert!(validate_url("https://user:pass@example.com/a").is_err());
    }

    #[tokio::test]
    async fn follows_valid_redirects_and_rejects_insecure_redirects_and_oversized_downloads() {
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
            "/bad-redirect".into(),
            MockResp {
                status: "302 Found",
                headers: vec![("Location", "http://example.com/file".into())],
                body: vec![],
            },
        );
        routes.insert(
            "/loopback-http-redirect".into(),
            MockResp {
                status: "302 Found",
                headers: vec![("Location", "http://127.0.0.1:8080/real".into())],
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
        let port = Url::parse(&base).unwrap().port().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let client = build_client(None).unwrap();

        let redir = Artifact {
            url: format!("{base}/redirect"),
            ..Default::default()
        };
        let downloaded = download(&client, &redir, 1024, dir.path(), None)
            .await
            .unwrap();
        assert_eq!(fs::read(downloaded.path()).unwrap(), b"hello");

        for rejected_url in [
            format!("http://127.0.0.1:{port}/real"),
            format!("http://localhost:{port}/real"),
            format!("{base}/bad-redirect"),
            format!("{base}/loopback-http-redirect"),
        ] {
            let item = Artifact {
                url: rejected_url.clone(),
                ..Default::default()
            };
            assert!(
                download(&client, &item, 1024, dir.path(), None)
                    .await
                    .is_err(),
                "expected failure for {rejected_url}"
            );
        }

        let too_big = Artifact {
            url: format!("{base}/real"),
            ..Default::default()
        };
        assert!(
            download(&client, &too_big, 4, dir.path(), None)
                .await
                .is_err()
        );
    }

    #[test]
    fn exe_path_strips_deleted_suffix_and_ui_dir_normalizes_parent_segments() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert_eq!(
                normalize_exe_path(PathBuf::from("/usr/local/bin/calibox-core (deleted)")),
                PathBuf::from("/usr/local/bin/calibox-core")
            );
            assert_eq!(
                normalize_exe_path(PathBuf::from("/usr/local/bin/calibox-core")),
                PathBuf::from("/usr/local/bin/calibox-core")
            );
        }

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("state");
        let ui_with_dotdot = tmp.path().join("cfg/../ui");
        assert!(validate_ui_dir(&data_dir, &ui_with_dotdot).is_ok());
        // Still rejects when normalized ui_dir equals data_dir.
        assert!(validate_ui_dir(&data_dir, &tmp.path().join("x/../state")).is_err());
    }

    #[tokio::test]
    async fn core_upgrade_verifies_platform_and_replaces_atomically() {
        let good = {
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
        };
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
                body: bad,
            },
        );
        let base = spawn_server(routes).await;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("calibox-core");
        fs::write(&target, b"old-binary").unwrap();

        let bad_updates = Updates {
            core: Some(Artifact {
                url: format!("{base}/core-bad"),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(bad_updates.apply_core_to(&target, None).await.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old-binary");

        let good_updates = Updates {
            core: Some(Artifact {
                url: format!("{base}/core-good"),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(good_updates.apply_core_to(&target, None).await.unwrap());
        assert_eq!(fs::read(&target).unwrap(), good);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
        assert!(!good_updates.apply_core_to(&target, None).await.unwrap());
    }

    fn pb_field(tag: u8, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() < 128);
        let mut out = vec![(tag << 3) | 2, payload.len() as u8];
        out.extend_from_slice(payload);
        out
    }

    // GeoIPList { GeoIP { code: "CN", cidr: 10.0.0.0/8 } }
    fn sample_geoip() -> Vec<u8> {
        let mut cidr = pb_field(1, &[10, 0, 0, 0]);
        cidr.extend_from_slice(&[0x10, 8]);
        let mut country = pb_field(1, b"CN");
        country.extend(pb_field(2, &cidr));
        pb_field(1, &country)
    }

    // GeoSiteList { GeoSite { code: "CN", domain: suffix example.com } }
    fn sample_geosite() -> Vec<u8> {
        let mut domain = vec![0x08, 2];
        domain.extend(pb_field(2, b"example.com"));
        let mut site = pb_field(1, b"CN");
        site.extend(pb_field(2, &domain));
        pb_field(1, &site)
    }

    #[tokio::test]
    async fn geo_upgrade_rejects_non_geo_payloads_and_keeps_installed_files() {
        let mut routes = HashMap::new();
        for (path, body) in [
            ("/geoip.dat", sample_geoip()),
            ("/geosite.dat", sample_geosite()),
            (
                "/error-page",
                b"<!DOCTYPE html><html><body>mirror unavailable</body></html>".to_vec(),
            ),
            ("/truncated", {
                let mut data = sample_geosite();
                data.truncate(data.len() - 4);
                data
            }),
        ] {
            routes.insert(
                path.into(),
                MockResp {
                    status: "200 OK",
                    headers: vec![],
                    body,
                },
            );
        }
        let base = spawn_server(routes).await;
        let data_dir = tempfile::tempdir().unwrap();
        fs::write(data_dir.path().join("geoip.dat"), b"old-ip").unwrap();
        fs::write(data_dir.path().join("geosite.dat"), b"old-site").unwrap();

        for (ip, site) in [
            ("error-page", "geosite.dat"),
            ("geoip.dat", "error-page"),
            ("geoip.dat", "truncated"),
        ] {
            let updates = Updates {
                geoip: Some(Artifact {
                    url: format!("{base}/{ip}"),
                    ..Default::default()
                }),
                geosite: Some(Artifact {
                    url: format!("{base}/{site}"),
                    ..Default::default()
                }),
                ..Default::default()
            };
            // Every attempt must fail: a bad download may never turn into "up to date".
            for _ in 0..2 {
                assert!(
                    updates
                        .apply("geo", data_dir.path(), None, None)
                        .await
                        .is_err(),
                    "{ip} + {site} must be rejected"
                );
            }
            assert_eq!(
                fs::read(data_dir.path().join("geoip.dat")).unwrap(),
                b"old-ip"
            );
            assert_eq!(
                fs::read(data_dir.path().join("geosite.dat")).unwrap(),
                b"old-site"
            );
        }
        // No temp or backup files are left behind.
        assert_eq!(fs::read_dir(data_dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn geo_snapshot_restores_previous_files_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let ip = dir.path().join("GeoIP.dat");
        let site = dir.path().join("geosite.dat");
        fs::write(&ip, b"old-ip").unwrap();

        // Restore: replaced file comes back, newly created file is removed.
        let snapshot = GeoSnapshot::take(dir.path()).unwrap();
        let staged = dir.path().join("staged");
        fs::write(&staged, b"new-ip").unwrap();
        fs::rename(&staged, &ip).unwrap();
        fs::write(&site, b"new-site").unwrap();
        snapshot.restore().unwrap();
        // An untouched file leaves no backup behind either.
        GeoSnapshot::take(dir.path()).unwrap().restore().unwrap();
        assert_eq!(fs::read(&ip).unwrap(), b"old-ip");
        assert!(!site.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

        // Dropping without restore keeps the update and removes the backups.
        let snapshot = GeoSnapshot::take(dir.path()).unwrap();
        fs::write(&staged, b"new-ip").unwrap();
        fs::rename(&staged, &ip).unwrap();
        drop(snapshot);
        assert_eq!(fs::read(&ip).unwrap(), b"new-ip");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn geo_upgrade_replaces_both_and_rolls_back_on_error() {
        let ip_data = sample_geoip();
        let site_data = sample_geosite();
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
        routes.insert(
            "/geosite-fail".into(),
            MockResp {
                status: "500 Internal Server Error",
                headers: vec![],
                body: vec![],
            },
        );
        let base = spawn_server(routes).await;

        let data_dir = tempfile::tempdir().unwrap();
        fs::write(data_dir.path().join("geoip.dat"), b"old-ip").unwrap();
        fs::write(data_dir.path().join("geosite.dat"), b"old-site").unwrap();

        let bad_geo = Updates {
            geoip: Some(Artifact {
                url: format!("{base}/geoip.dat"),
                ..Default::default()
            }),
            geosite: Some(Artifact {
                url: format!("{base}/geosite-fail"),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            bad_geo
                .apply("geo", data_dir.path(), None, None)
                .await
                .is_err()
        );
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
                ..Default::default()
            }),
            geosite: Some(Artifact {
                url: format!("{base}/geosite.dat"),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            ok_geo
                .apply("geo", data_dir.path(), None, None)
                .await
                .unwrap()
        );
        assert_eq!(
            fs::read(data_dir.path().join("geoip.dat")).unwrap(),
            ip_data
        );
        assert_eq!(
            fs::read(data_dir.path().join("geosite.dat")).unwrap(),
            site_data
        );
        assert!(
            !ok_geo
                .apply("geo", data_dir.path(), None, None)
                .await
                .unwrap()
        );

        // Rollback when second replace fails (geosite.dat is a directory)
        let rb_dir = tempfile::tempdir().unwrap();
        fs::write(rb_dir.path().join("geoip.dat"), b"orig-ip").unwrap();
        fs::create_dir(rb_dir.path().join("geosite.dat")).unwrap();
        fs::write(rb_dir.path().join("geosite.dat/keep"), b"x").unwrap();
        assert!(
            ok_geo
                .apply("geo", rb_dir.path(), None, None)
                .await
                .is_err()
        );
        assert_eq!(
            fs::read(rb_dir.path().join("geoip.dat")).unwrap(),
            b"orig-ip"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_database_that_a_rule_needs_is_downloaded_when_missing() {
        let resp = MockResp {
            status: "200 OK",
            headers: vec![],
            body: sample_geosite(),
        };
        let base = spawn_server(HashMap::from([("/geosite.dat".into(), resp)])).await;
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config.yaml");
        let check = async |url: &str, rule: &str, dir: &Path| {
            let yaml = format!(
                "config:\n  updates:\n    geosite:\n      url: {base}{url}\ninbounds:\n  - name: local\n    type: mixed\n    listen: 127.0.0.1:17899\noutbounds: []\nroute:\n  - {rule}\n  - MATCH,DIRECT\n"
            );
            fs::write(&config, yaml).unwrap();
            crate::run_cli_with(&config, true, Some(dir), None).await
        };

        let dir = root.path().join("unused");
        check("/geosite.dat", "DOMAIN,example.com,DIRECT", &dir)
            .await
            .unwrap();
        assert!(!dir.join("geosite.dat").exists());

        let dir = root.path().join("new");
        check("/geosite.dat", "GEOSITE,cn,DIRECT", &dir)
            .await
            .unwrap();
        assert_eq!(fs::read(dir.join("geosite.dat")).unwrap(), sample_geosite());

        #[cfg(unix)]
        {
            let dir = root.path().join("imported");
            let profile = "rules:\n  - GEOSITE,cn,DIRECT\n  - MATCH,DIRECT\n";
            let source = format!("{base}/geosite.dat");
            crate::android_bridge::import_profile(profile, &dir, &source).unwrap();
            assert_eq!(fs::read(dir.join("geosite.dat")).unwrap(), sample_geosite());
        }

        let dir = root.path().join("broken");
        let error = check("/none", "GEOSITE,cn,DIRECT", &dir).await.unwrap_err();
        assert!(format!("{error:#}").contains("missing geosite.dat in"));
        assert!(!dir.join("geosite.dat").exists());
    }

    #[tokio::test]
    async fn databases_update_one_by_one_or_together() {
        use maxminddb_writer::{Database, metadata::IpVersion, paths::IpAddrWithMask};
        let mmdb = |key: &'static str, value: &'static str| {
            let mut db = Database::default();
            db.metadata.ip_version = IpVersion::V4;
            let data = db
                .insert_value(std::collections::HashMap::from([(key, value)]))
                .unwrap();
            db.insert_node("203.0.113.0/24".parse::<IpAddrWithMask>().unwrap(), data);
            let mut bytes = Vec::new();
            db.write_to(&mut bytes).unwrap();
            bytes
        };
        let asn = mmdb("asn", "AS64500");
        let mut routes = HashMap::new();
        for (path, body) in [
            ("/geoip.dat", sample_geoip()),
            ("/asn", asn.clone()),
            ("/country", mmdb("country", "CN")),
        ] {
            let resp = MockResp {
                status: "200 OK",
                headers: vec![],
                body,
            };
            routes.insert(path.into(), resp);
        }
        let base = spawn_server(routes).await;
        let source = |path: &str| {
            Some(Artifact {
                url: format!("{base}{path}"),
                ..Default::default()
            })
        };
        let dir = tempfile::tempdir().unwrap();
        let updates = Updates {
            geoip: source("/geoip.dat"),
            asn: source("/asn"),
            ..Default::default()
        };
        assert!(updates.apply("asn", dir.path(), None, None).await.unwrap());
        assert_eq!(fs::read(dir.path().join("ASN.mmdb")).unwrap(), asn);
        assert!(!dir.path().join("geoip.dat").exists());
        assert!(!updates.apply("asn", dir.path(), None, None).await.unwrap());
        assert!(
            updates
                .apply("geosite", dir.path(), None, None)
                .await
                .is_err()
        );
        assert!(updates.apply("geo", dir.path(), None, None).await.unwrap());
        assert!(dir.path().join("geoip.dat").exists());

        for wrong in ["/country", "/geoip.dat"] {
            let updates = Updates {
                asn: source(wrong),
                ..Default::default()
            };
            assert!(updates.apply("asn", dir.path(), None, None).await.is_err());
        }
        assert_eq!(fs::read(dir.path().join("ASN.mmdb")).unwrap(), asn);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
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
                body: good_zip,
            },
        );
        routes.insert(
            "/ui-traversal.zip".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: traversal_zip,
            },
        );
        routes.insert(
            "/ui-symlink.zip".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: symlink_zip,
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
        for path in ["/ui-traversal.zip", "/ui-symlink.zip"] {
            let u = Updates {
                ui: Some(Artifact {
                    url: format!("{base}{path}"),
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert!(u.apply("ui", &data_dir, Some(&ui_dir), None).await.is_err());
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
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            ok_ui
                .apply("ui", &data_dir, Some(&data_dir), None)
                .await
                .is_err()
        );
        assert!(
            ok_ui
                .apply("ui", &data_dir, Some(root.path()), None)
                .await
                .is_err()
        );

        // Valid UI upgrade replaces ui_dir and leaves unrelated dirs untouched
        assert!(
            ok_ui
                .apply("ui", &data_dir, Some(&ui_dir), None)
                .await
                .unwrap()
        );
        assert_eq!(fs::read(ui_dir.join("index.html")).unwrap(), b"<h1>v2</h1>");
        assert_eq!(
            fs::read(ui_dir.join("assets/app.js")).unwrap(),
            b"console.log(2);"
        );
        assert_eq!(fs::read(unrelated.join("note.txt")).unwrap(), b"safe");
        assert!(
            !ok_ui
                .apply("ui", &data_dir, Some(&ui_dir), None)
                .await
                .unwrap()
        );
    }

    #[test]
    fn validate_checks_each_source_and_initial_delay() {
        use calibox_config::UpdateInterval;

        // Every database stands alone.
        let source = |url: &str, secs| {
            Some(Artifact {
                url: url.into(),
                interval: UpdateInterval::from_secs(secs).unwrap(),
            })
        };
        let ok = Updates {
            geoip: source("https://example.com/geoip.dat", 600),
            asn: source("https://example.com/ASN.mmdb", 1200),
            ..Default::default()
        };
        assert!(validate(&ok).is_ok());
        let insecure = Updates {
            asn: source("http://example.com/ASN.mmdb", 600),
            ..Default::default()
        };
        assert!(validate(&insecure).is_err());

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let ui_dir = tmp.path().join("ui");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&ui_dir).unwrap();
        assert_eq!(
            initial_delay("geoip", Duration::from_secs(3600), &data_dir, Some(&ui_dir)),
            Duration::ZERO
        );
        assert_eq!(
            initial_delay("ui", Duration::from_secs(3600), &data_dir, Some(&ui_dir)),
            Duration::ZERO
        );

        fs::write(data_dir.join("geoip.dat"), b"ip").unwrap();
        for missing in ["geosite", "geoapp", "asn"] {
            assert_eq!(
                initial_delay(missing, Duration::from_secs(3600), &data_dir, None),
                Duration::ZERO
            );
        }
        fs::write(ui_dir.join("index.html"), b"ui").unwrap();
        assert!(
            initial_delay("geoip", Duration::from_secs(3600), &data_dir, Some(&ui_dir))
                > Duration::from_secs(3500)
        );
        assert!(
            initial_delay("ui", Duration::from_secs(3600), &data_dir, Some(&ui_dir))
                > Duration::from_secs(3500)
        );
    }

    #[tokio::test]
    async fn rejects_unknown_kind_and_missing_config() {
        let dir = tempfile::tempdir().unwrap();
        let empty = Updates::default();
        assert!(
            empty
                .apply("unknown", dir.path(), None, None)
                .await
                .is_err()
        );
        assert!(empty.apply("core", dir.path(), None, None).await.is_err());
        for kind in ["geo", "geoip", "geosite", "geoapp", "asn"] {
            assert!(empty.apply(kind, dir.path(), None, None).await.is_err());
        }
        assert!(empty.apply("ui", dir.path(), None, None).await.is_err());
    }

    #[tokio::test]
    async fn update_client_resolves_via_update_ns() {
        use hickory_proto::{
            op::{Message, MessageType, ResponseCode},
            rr::{RData, Record, RecordType, rdata::A},
        };
        use std::net::Ipv4Addr;

        let dns_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let dns_srv = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_vec(&buf[..n]) {
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response)
                        .set_recursion_desired(req.recursion_desired())
                        .set_recursion_available(true)
                        .set_response_code(ResponseCode::NoError);
                    if let Some(q) = req.queries().first() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(Ipv4Addr::LOCALHOST)),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = dns_sock.send_to(&wire, peer).await;
                    }
                }
            }
        });

        let dns_cfg: calibox_dns::Config = serde_json::from_value(serde_json::json!({
            "enable": false,
            "ipv6": false,
            "update-ns": [format!("udp://{dns_addr}")]
        }))
        .unwrap();
        let resolver = calibox_dns::Resolver::new(dns_cfg, "").unwrap();

        let mut routes = HashMap::new();
        routes.insert(
            "/payload".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: b"ok".to_vec(),
            },
        );
        let base = spawn_server(routes).await;
        let port = Url::parse(&base).unwrap().port().unwrap();
        let client = build_client(Some(&resolver)).unwrap();
        let resolve = UpdateDnsResolver(resolver.clone());
        let resolved: Vec<std::net::SocketAddr> =
            reqwest::dns::Resolve::resolve(&resolve, "update.invalid".parse().unwrap())
                .await
                .unwrap()
                .collect();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let body = client
            .get(format!("https://update.invalid:{port}/payload"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"ok");
        dns_srv.abort();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn core_upgrade_preflight_rejects_failing_binary_without_replacing() {
        let false_bin = ["/usr/bin/false", "/bin/false"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .expect("find /bin/false");
        let true_bin = ["/usr/bin/true", "/bin/true"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .expect("find /bin/true");
        let false_bytes = fs::read(false_bin).unwrap();
        let true_bytes = fs::read(true_bin).unwrap();
        if !is_valid_platform_header(&false_bytes) || !is_valid_platform_header(&true_bytes) {
            return;
        }

        let mut routes = HashMap::new();
        routes.insert(
            "/core-fail-check".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: false_bytes,
            },
        );
        routes.insert(
            "/core-pass-check".into(),
            MockResp {
                status: "200 OK",
                headers: vec![],
                body: true_bytes.clone(),
            },
        );
        let base = spawn_server(routes).await;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("calibox-core");
        let cfg_path = dir.path().join("config.yaml");
        fs::write(&target, b"existing-core-binary").unwrap();
        fs::write(&cfg_path, b"config:\n  mode: rule\n").unwrap();

        let bad_updates = Updates {
            core: Some(Artifact {
                url: format!("{base}/core-fail-check"),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = bad_updates
            .apply_core_to_checked(&target, Some((dir.path(), &cfg_path)), None)
            .await
            .expect_err("staged binary failing --check must be rejected");
        assert!(err.to_string().contains("rejected current configuration"));
        assert_eq!(fs::read(&target).unwrap(), b"existing-core-binary");

        let ok_updates = Updates {
            core: Some(Artifact {
                url: format!("{base}/core-pass-check"),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            ok_updates
                .apply_core_to_checked(&target, Some((dir.path(), &cfg_path)), None)
                .await
                .unwrap()
        );
        assert_eq!(fs::read(&target).unwrap(), true_bytes);
    }
}
