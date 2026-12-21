use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use maxminddb::{Reader, geoip2};
use prost::{Message, bytes::Bytes};

use crate::{DomainSet, DomainSetBuilder, IpSet, RoutePerf};

type Database = Reader<Vec<u8>>;

pub(super) struct GeoData {
    perf: RoutePerf,
    geoip: Option<Index>,
    geosite: Option<Index>,
    mmdb: Option<Arc<Database>>,
    countries: HashMap<String, (Arc<IpSet>, bool)>,
    sites: HashMap<String, Arc<DomainSet>>,
}

impl GeoData {
    pub(super) fn new(perf: RoutePerf) -> Self {
        Self {
            perf,
            geoip: None,
            geosite: None,
            mmdb: None,
            countries: HashMap::new(),
            sites: HashMap::new(),
        }
    }
}

pub(super) struct GeoIp {
    backend: Backend,
    invert: bool,
}

enum Backend {
    Lan,
    Dat(Arc<IpSet>),
    Mmdb(Arc<Database>, String),
}

impl GeoIp {
    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let matched = match &self.backend {
            Backend::Lan => is_lan(ip),
            Backend::Dat(set) => set.contains(ip),
            Backend::Mmdb(db, code) => country_matches(db, ip, code),
        };
        matched != self.invert
    }
}

fn is_lan(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
        }
}

fn country_matches(db: &Database, ip: IpAddr, code: &str) -> bool {
    match db.metadata.database_type.as_str() {
        "sing-geoip" | "Meta-geoip0" => {
            #[derive(serde::Deserialize)]
            #[serde(untagged)]
            enum Codes {
                Single(String),
                Multiple(Vec<String>),
            }
            match db.lookup::<Codes>(ip) {
                Ok(Some(Codes::Single(name))) => name.eq_ignore_ascii_case(code),
                Ok(Some(Codes::Multiple(names))) => {
                    names.iter().any(|name| name.eq_ignore_ascii_case(code))
                }
                _ => false,
            }
        }
        _ => db
            .lookup::<geoip2::Country>(ip)
            .ok()
            .flatten()
            .and_then(|r| r.country)
            .and_then(|country| country.iso_code)
            .is_some_and(|name| name.eq_ignore_ascii_case(code)),
    }
}

impl GeoData {
    pub(super) fn ip(&mut self, dir: &Path, value: &str) -> Result<GeoIp> {
        let (code, mut invert) = selector(value)?;
        let backend = if code == "lan" {
            Backend::Lan
        } else {
            if self.geoip.is_none() {
                self.geoip = Some(match find_file(dir, &["geoip.dat"])? {
                    Some(path) => Index::load(&path)?,
                    None => Index::default(),
                });
            }
            if let Some(raw) = self.geoip.as_ref().and_then(|index| index.0.get(&code)) {
                if !self.countries.contains_key(&code) {
                    let group = Country::decode(raw.clone())?;
                    let nets = group
                        .cidrs
                        .into_iter()
                        .map(Cidr::net)
                        .collect::<Result<Vec<_>>>()?;
                    self.countries.insert(
                        code.clone(),
                        (
                            Arc::new(IpSet::new_with_perf(nets, &self.perf)),
                            group.reverse_match,
                        ),
                    );
                }
                let (set, reverse) = &self.countries[&code];
                invert ^= reverse;
                Backend::Dat(Arc::clone(set))
            } else {
                if self.mmdb.is_none() {
                    let path = find_file(
                        dir,
                        &[
                            "Country.mmdb",
                            "GeoLite2-Country.mmdb",
                            "GeoIP2-Country.mmdb",
                            "geoip.mmdb",
                        ],
                    )?
                    .context("GEOIP group missing from geoip.dat and no MMDB available")?;
                    self.mmdb = Some(Arc::new(
                        Reader::open_readfile(&path).with_context(|| path.display().to_string())?,
                    ));
                }
                Backend::Mmdb(Arc::clone(self.mmdb.as_ref().unwrap()), code)
            }
        };
        Ok(GeoIp { backend, invert })
    }

    pub(super) fn site(&mut self, dir: &Path, value: &str) -> Result<(Arc<DomainSet>, bool)> {
        let (key, invert) = selector(value)?;
        if let Some(set) = self.sites.get(&key) {
            return Ok((Arc::clone(set), invert));
        }
        let mut parts = key.split('@');
        let name = parts.next().unwrap();
        let attrs: Vec<_> = parts.map(str::trim).collect();
        ensure!(
            !name.is_empty() && attrs.iter().all(|s| !s.is_empty() && *s != "!"),
            "invalid GEOSITE selector"
        );
        if self.geosite.is_none() {
            let path = find_file(dir, &["geosite.dat"])?
                .with_context(|| format!("missing geosite.dat in {}", dir.display()))?;
            self.geosite = Some(Index::load(&path)?);
        }
        let raw = self
            .geosite
            .as_ref()
            .and_then(|index| index.0.get(name))
            .context("missing GEOSITE group")?;
        let mut set = DomainSetBuilder::default();
        for domain in Site::decode(raw.clone())?.domains {
            if attrs.iter().all(|attr| domain.has_attr(attr)) {
                ensure!(!domain.value.is_empty(), "empty GEOSITE domain");
                match domain.kind {
                    0 => set.keywords.push(domain.value.to_ascii_lowercase()),
                    1 => set.regex_patterns.push(domain.value),
                    2 => {
                        set.suffix.insert(domain.value.to_ascii_lowercase());
                    }
                    3 => {
                        set.full.insert(domain.value.to_ascii_lowercase());
                    }
                    _ => bail!("unknown GEOSITE domain type {}", domain.kind),
                }
            }
        }
        let set = Arc::new(
            set.build(self.perf.domain_matcher)
                .map_err(|_| anyhow::anyhow!("invalid GEOSITE regex"))?,
        );
        self.sites.insert(key, Arc::clone(&set));
        Ok((set, invert))
    }
}

fn selector(value: &str) -> Result<(String, bool)> {
    let code = value.strip_prefix('!').unwrap_or(value);
    ensure!(!code.is_empty(), "missing geo code");
    Ok((code.to_ascii_lowercase(), value.starts_with('!')))
}

fn find_file(dir: &Path, names: &[&str]) -> Result<Option<PathBuf>> {
    let files = fs::read_dir(dir)
        .with_context(|| dir.display().to_string())?
        .collect::<std::io::Result<Vec<_>>>()?;
    for name in names {
        if let Some(entry) = files
            .iter()
            .find(|f| f.file_name().eq_ignore_ascii_case(name))
        {
            return Ok(Some(entry.path()));
        }
    }
    Ok(None)
}

// Both .dat formats store repeated length-delimited messages at field 1.
// Index those slices by code and decode records only for requested groups.
// The parser drops the backing bytes when Router::new returns.
#[derive(Default)]
struct Index(HashMap<String, Bytes>);

#[cfg(any(target_os = "linux", target_os = "android"))]
struct MappedFile {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
// SAFETY: Read-only private file mapping is immutable and owned via `Bytes`.
unsafe impl Send for MappedFile {}
#[cfg(any(target_os = "linux", target_os = "android"))]
// SAFETY: Concurrent reads of an immutable `PROT_READ` mapping are safe across threads.
unsafe impl Sync for MappedFile {}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl AsRef<[u8]> for MappedFile {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to a valid read-only mapping of `self.len` bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for MappedFile {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` / `self.len` match the exact `mmap` allocation.
        unsafe {
            let _ = libc::madvise(
                self.ptr.as_ptr().cast::<libc::c_void>(),
                self.len,
                libc::MADV_DONTNEED,
            );
            libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }
    }
}

fn read_geo_bytes(path: &Path) -> Result<Bytes> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;

        let file = fs::File::open(path).with_context(|| path.display().to_string())?;
        let raw_len = file
            .metadata()
            .with_context(|| path.display().to_string())?
            .len();
        let len = usize::try_from(raw_len).with_context(|| path.display().to_string())?;
        if len == 0 {
            return Ok(Bytes::new());
        }
        // SAFETY: `file` is open for reading and `len > 0` matches its metadata length.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if raw != libc::MAP_FAILED {
            if let Some(ptr) = std::ptr::NonNull::new(raw.cast::<u8>()) {
                // SAFETY: `raw` / `len` is the live mapping we just created.
                let _ = unsafe { libc::madvise(raw, len, libc::MADV_SEQUENTIAL) };
                return Ok(Bytes::from_owner(MappedFile { ptr, len }));
            }
            // SAFETY: Unreachable on Linux/Android; release mapping if somehow null.
            unsafe {
                libc::munmap(raw, len);
            }
        }
    }
    Ok(Bytes::from(
        fs::read(path).with_context(|| path.display().to_string())?,
    ))
}

impl Index {
    fn load(path: &Path) -> Result<Self> {
        let data = read_geo_bytes(path)?;
        let list = List::decode(data).with_context(|| path.display().to_string())?;
        let mut index = HashMap::with_capacity(list.entries.len());
        for entry in list.entries {
            let code = Header::decode(entry.as_ref())?.code.to_ascii_lowercase();
            ensure!(!code.is_empty(), "missing group code in {}", path.display());
            index.insert(code, entry);
        }
        index.shrink_to_fit();
        Ok(Self(index))
    }
}

/// Which v2ray-style `.dat` file a payload is expected to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoFileKind {
    Ip,
    Site,
}

/// Fully decode a `geoip.dat` / `geosite.dat` candidate without installing it.
/// Rejects anything the router could not load later: non-protobuf payloads,
/// truncated bodies, empty lists, and malformed groups.
pub fn validate_geo_file(path: &Path, kind: GeoFileKind) -> Result<()> {
    let index = Index::load(path)?;
    ensure!(!index.0.is_empty(), "no geo groups in {}", path.display());
    for (code, raw) in index.0 {
        match kind {
            GeoFileKind::Ip => {
                for cidr in Country::decode(raw)
                    .with_context(|| format!("GEOIP group {code}"))?
                    .cidrs
                {
                    cidr.net().with_context(|| format!("GEOIP group {code}"))?;
                }
            }
            GeoFileKind::Site => {
                for domain in Site::decode(raw)
                    .with_context(|| format!("GEOSITE group {code}"))?
                    .domains
                {
                    ensure!(
                        !domain.value.is_empty() && (0..=3).contains(&domain.kind),
                        "invalid domain in GEOSITE group {code}"
                    );
                }
            }
        }
    }
    Ok(())
}

#[derive(Message)]
struct List {
    #[prost(bytes = "bytes", repeated, tag = "1")]
    entries: Vec<Bytes>,
}

#[derive(Message)]
struct Header {
    #[prost(string, tag = "1")]
    code: String,
}

#[derive(Message)]
struct Country {
    #[prost(message, repeated, tag = "2")]
    cidrs: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    reverse_match: bool,
}

#[derive(Message)]
struct Cidr {
    #[prost(bytes = "bytes", tag = "1")]
    ip: Bytes,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}

impl Cidr {
    fn net(self) -> Result<IpNet> {
        let ip = match self.ip.len() {
            4 => IpAddr::from(<[u8; 4]>::try_from(self.ip.as_ref())?),
            16 => IpAddr::from(<[u8; 16]>::try_from(self.ip.as_ref())?),
            size => bail!("invalid GEOIP address length {size}"),
        };
        Ok(IpNet::new(ip, self.prefix.try_into()?)?)
    }
}

#[derive(Message)]
struct Site {
    #[prost(message, repeated, tag = "2")]
    domains: Vec<Domain>,
}

#[derive(Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attrs: Vec<Attribute>,
}

impl Domain {
    fn has_attr(&self, selector: &str) -> bool {
        let name = selector.strip_prefix('!').unwrap_or(selector);
        self.attrs.iter().any(|a| a.key.eq_ignore_ascii_case(name)) != selector.starts_with('!')
    }
}

#[derive(Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
}

#[cfg(test)]
mod validate_tests {
    use super::*;

    fn field(tag: u8, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() < 128);
        let mut out = vec![(tag << 3) | 2, payload.len() as u8];
        out.extend_from_slice(payload);
        out
    }

    fn geoip() -> Vec<u8> {
        let mut cidr = field(1, &[10, 0, 0, 0]);
        cidr.extend_from_slice(&[0x10, 8]);
        let mut country = field(1, b"CN");
        country.extend(field(2, &cidr));
        field(1, &country)
    }

    fn geosite() -> Vec<u8> {
        let mut domain = vec![0x08, 2];
        domain.extend(field(2, b"example.com"));
        let mut site = field(1, b"CN");
        site.extend(field(2, &domain));
        field(1, &site)
    }

    #[test]
    fn accepts_valid_and_rejects_garbage_truncated_or_empty_geo_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.dat");
        let check = |data: &[u8], kind| {
            fs::write(&path, data).unwrap();
            validate_geo_file(&path, kind)
        };
        check(&geoip(), GeoFileKind::Ip).unwrap();
        check(&geosite(), GeoFileKind::Site).unwrap();

        let html = b"<!DOCTYPE html><html><body>502 Bad Gateway</body></html>";
        assert!(check(html, GeoFileKind::Ip).is_err());
        assert!(check(html, GeoFileKind::Site).is_err());
        assert!(check(b"", GeoFileKind::Ip).is_err());
        let full = geoip();
        assert!(check(&full[..full.len() - 3], GeoFileKind::Ip).is_err());
        let full = geosite();
        assert!(check(&full[..full.len() - 3], GeoFileKind::Site).is_err());
        // A geoip payload must not pass as geosite with bogus domains, and vice versa.
        assert!(check(&geosite(), GeoFileKind::Ip).is_err());
    }
}
