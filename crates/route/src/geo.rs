use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use maxminddb::{Reader, geoip2};
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use prost::{Message, bytes::Bytes};

use crate::app::{AppSet, AppSetBuilder};
use crate::{DomainSet, DomainSetBuilder, Flow, IpMatcher, IpSet, LoadTime, RoutePerf};

pub(crate) type Database = Reader<Vec<u8>>;

/// Data of a rule that can be loaded once a connection needs it.
pub(crate) struct Lazy<T> {
    name: String,
    value: OnceLock<T>,
    /// Dropped once it was used.
    source: Mutex<Option<Source<T>>>,
}

type Source<T> = Box<dyn Fn() -> Result<T> + Send>;

impl<T> Lazy<T> {
    fn new(
        when: LoadTime,
        name: String,
        source: impl Fn() -> Result<T> + Send + 'static,
    ) -> Result<Arc<Self>> {
        let lazy = Self {
            name,
            value: OnceLock::new(),
            source: Mutex::new(Some(Box::new(source))),
        };
        if when == LoadTime::Always {
            lazy.load()?;
        }
        Ok(Arc::new(lazy))
    }

    pub(crate) fn get(&self) -> Option<&T> {
        self.value.get()
    }

    /// Others that need it wait here meanwhile. After an error, the next one tries again.
    fn load(&self) -> Result<()> {
        let mut source = self.source.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(read) = &*source {
            let start = Instant::now();
            let value = read().with_context(|| format!("cannot load {}", self.name))?;
            let _ = self.value.set(value);
            *source = None;
            tracing::debug!(data = %self.name, elapsed = ?start.elapsed(), "route data loaded");
        }
        Ok(())
    }
}

trait LoadNow: Send + Sync {
    fn load_now(&self) -> Result<()>;
}

impl<T: Send + Sync> LoadNow for Lazy<T> {
    fn load_now(&self) -> Result<()> {
        self.load()
    }
}

/// Data that a connection has to wait for, see [`Step::Load`](crate::Step::Load).
pub struct Load(Arc<dyn LoadNow>);

impl Load {
    pub(crate) fn of<T: Send + Sync + 'static>(data: &Arc<Lazy<T>>) -> Self {
        Self(data.clone())
    }

    /// Reads a file, so this can take some time.
    pub fn run(&self) -> Result<()> {
        self.0.load_now()
    }
}

pub(super) struct GeoData {
    perf: RoutePerf,
    geoip: Option<Index>,
    geosite: Option<Index>,
    mmdb: Option<Arc<Lazy<Database>>>,
    asn: Option<Arc<Lazy<Database>>>,
    countries: HashMap<String, Arc<Lazy<Country>>>,
    sites: HashMap<String, Arc<Lazy<DomainSet>>>,
    geoapp: Option<Index>,
    apps: HashMap<String, Arc<AppSet>>,
}

impl GeoData {
    pub(super) fn new(perf: RoutePerf) -> Self {
        Self {
            perf,
            geoip: None,
            geosite: None,
            mmdb: None,
            asn: None,
            countries: HashMap::new(),
            sites: HashMap::new(),
            geoapp: None,
            apps: HashMap::new(),
        }
    }
}

pub(crate) struct GeoIp {
    backend: Backend,
    invert: bool,
}

enum Backend {
    Lan,
    Country(Arc<Lazy<Country>>),
    Mmdb(Arc<Lazy<Database>>, String),
}

/// The addresses of a group.
pub(crate) struct Country {
    set: IpSet,
    /// The group has all other addresses.
    invert: bool,
}

impl GeoIp {
    /// `None` if the data is not loaded yet.
    pub(crate) fn contains(&self, ip: IpAddr, flow: &Flow<'_>) -> Option<bool> {
        let ip = ip.to_canonical();
        let matched = match &self.backend {
            Backend::Lan => is_lan(ip),
            Backend::Country(country) => {
                let country = flow.loaded(country)?;
                country.set.contains(ip) != country.invert
            }
            Backend::Mmdb(db, code) => country_matches(flow.loaded(db)?, ip, code),
        };
        Some(matched != self.invert)
    }
}

/// Autonomous systems, looked up in an MMDB.
pub(crate) struct Asn {
    pub(crate) db: Arc<Lazy<Database>>,
    pub(crate) numbers: Vec<u32>,
}

impl Asn {
    pub(crate) fn number(db: &Database, ip: IpAddr) -> Option<u32> {
        db.lookup::<AsnRecord>(ip).ok()??.number()
    }

    pub(crate) fn contains(&self, number: Option<u32>) -> bool {
        number.is_some_and(|number| self.numbers.contains(&number))
    }
}

/// The number and the name of the autonomous system.
pub(crate) fn autonomous_system(db: &Database, ip: IpAddr) -> Option<(u32, Option<String>)> {
    let record = db.lookup::<AsnRecord>(ip.to_canonical()).ok()??;
    let name = record.autonomous_system_organization.or(record.as_name);
    Some((record.number()?, name.map(str::to_owned)))
}

/// MaxMind has a number, IPinfo a string such as "AS13335".
#[derive(serde::Deserialize)]
struct AsnRecord<'a> {
    autonomous_system_number: Option<u32>,
    #[serde(borrow)]
    autonomous_system_organization: Option<&'a str>,
    #[serde(borrow)]
    asn: Option<&'a str>,
    #[serde(borrow)]
    as_name: Option<&'a str>,
}

impl AsnRecord<'_> {
    fn number(&self) -> Option<u32> {
        self.autonomous_system_number
            .or_else(|| self.asn?.trim_start_matches("AS").parse().ok())
    }
}

/// Other databases, such as the one for countries, have the same file format.
fn validate_asn(path: &Path) -> Result<()> {
    let db = Reader::open_readfile(path).with_context(|| path.display().to_string())?;
    let all = if db.metadata.ip_version == 6 {
        "::/0"
    } else {
        "0.0.0.0/0"
    };
    for item in db.within::<AsnRecord>(all.parse()?)? {
        if item?.info.number().is_some() {
            return Ok(());
        }
    }
    bail!("no ASN in {}", path.display())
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

/// The codes of an address in the databases of sing-box and mihomo.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Codes {
    Single(String),
    Multiple(Vec<String>),
}

impl Codes {
    fn has(&self, code: &str) -> bool {
        match self {
            Self::Single(name) => name.eq_ignore_ascii_case(code),
            Self::Multiple(names) => names.iter().any(|name| name.eq_ignore_ascii_case(code)),
        }
    }
}

fn has_codes<S: AsRef<[u8]>>(db: &Reader<S>) -> bool {
    matches!(
        db.metadata.database_type.as_str(),
        "sing-geoip" | "Meta-geoip0"
    )
}

fn country_is(record: &geoip2::Country, code: &str) -> bool {
    let country = record.country.as_ref().and_then(|country| country.iso_code);
    country.is_some_and(|name| name.eq_ignore_ascii_case(code))
}

fn country_matches<S: AsRef<[u8]>>(db: &Reader<S>, ip: IpAddr, code: &str) -> bool {
    if has_codes(db) {
        matches!(db.lookup::<Codes>(ip), Ok(Some(codes)) if codes.has(code))
    } else {
        matches!(db.lookup(ip), Ok(Some(country)) if country_is(&country, code))
    }
}

/// The networks in the search tree of an MMDB, each with the position of its data. Many networks
/// share the same data, and `Reader::within` decodes it again for each of them.
struct Tree<'a> {
    bytes: &'a [u8],
    nodes: usize,
    record_bits: usize,
}

impl Tree<'_> {
    /// The node or the data below a node. `nodes` means nothing.
    fn child(&self, node: usize, right: bool) -> Result<usize> {
        let size = self.record_bits / 4;
        let record = self
            .bytes
            .get(node * size..(node + 1) * size)
            .context("search tree is cut off")?;
        let number = |bytes: &[u8]| {
            bytes
                .iter()
                .fold(0, |all, &byte| all << 8 | usize::from(byte))
        };
        Ok(match (self.record_bits, right) {
            // The byte in the middle has the highest bits of both.
            (28, false) => usize::from(record[3] >> 4) << 24 | number(&record[..3]),
            (28, true) => usize::from(record[3] & 0xf) << 24 | number(&record[4..]),
            (24 | 32, _) => number(&record[if right { size / 2 } else { 0 }..][..size / 2]),
            _ => bail!("unknown record size {}", self.record_bits),
        })
    }

    /// `width` is the number of address bits below `start`.
    fn walk(&self, start: usize, width: u8, mut found: impl FnMut(IpNet, usize)) -> Result<()> {
        let mut stack = vec![(start, 0u128, 0u8)];
        while let Some((node, address, depth)) = stack.pop() {
            // IPv4 addresses are also at `::/96` and `::ffff:0:0/96`.
            if width == 128 && depth == 96 && matches!(address >> 32, 0 | 0xffff) {
                continue;
            }
            if node < self.nodes {
                ensure!(depth < width, "search tree is too deep");
                let bit = 1 << (width - 1 - depth);
                stack.push((self.child(node, true)?, address | bit, depth + 1));
                stack.push((self.child(node, false)?, address, depth + 1));
            } else if node > self.nodes {
                let ip = match width {
                    32 => IpAddr::from((address as u32).to_be_bytes()),
                    _ => IpAddr::from(address.to_be_bytes()),
                };
                found(IpNet::new(ip, depth)?, node);
            }
        }
        Ok(())
    }
}

/// All networks of a country, so that the database does not have to stay in memory.
fn country_nets(path: &Path, code: &str) -> Result<Vec<IpNet>> {
    let bytes = fs::read(path)?;
    let db = Reader::from_source(bytes.as_slice())?;
    let tree = Tree {
        bytes: &bytes,
        nodes: db.metadata.node_count as usize,
        record_bits: db.metadata.record_size.into(),
    };
    let mut nets = Vec::new();
    let mut known = HashMap::new();
    let mut found = |net: IpNet, data: usize| {
        if *known
            .entry(data)
            .or_insert_with(|| country_matches(&db, net.addr(), code))
        {
            nets.push(net);
        }
    };
    let mut v4 = 0;
    if db.metadata.ip_version == 6 {
        tree.walk(0, 128, &mut found)?;
        for _ in 0..96 {
            if v4 < tree.nodes {
                v4 = tree.child(v4, false)?;
            }
        }
    }
    tree.walk(v4, 32, &mut found)?;
    Ok(nets)
}

/// A rule needs a database that is not in the data directory.
#[derive(Debug)]
pub struct MissingGeoFile {
    pub name: &'static str,
    pub dir: PathBuf,
}

impl std::fmt::Display for MissingGeoFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "missing {} in {}", self.name, self.dir.display())
    }
}

impl std::error::Error for MissingGeoFile {}

fn missing(name: &'static str, dir: &Path) -> anyhow::Error {
    let dir = dir.to_path_buf();
    MissingGeoFile { name, dir }.into()
}

/// The numbers of an `IP-ASN` rule.
pub(super) fn asn_numbers(value: &str) -> Result<Vec<u32>> {
    value
        .split('/')
        .map(|number| {
            let number = number.trim();
            let digits = number.strip_prefix("AS").unwrap_or(number);
            digits.parse().context("invalid ASN")
        })
        .collect()
}

impl GeoData {
    pub(super) fn asn_database(&mut self, dir: &Path) -> Result<Arc<Lazy<Database>>> {
        if self.asn.is_none() {
            let names = ["ASN.mmdb", "GeoLite2-ASN.mmdb", "GeoIP2-ASN.mmdb"];
            let path = find_file(dir, &names)?.ok_or_else(|| missing("ASN.mmdb", dir))?;
            self.asn = Some(lazy_mmdb(self.perf.load_asndata, path)?);
        }
        Ok(self.asn.clone().unwrap())
    }

    /// The database that a rule uses. With `load-asndata: always`, also without such a rule.
    pub(super) fn loaded_asn(&mut self, dir: &Path) -> Option<Arc<Lazy<Database>>> {
        if self.asn.is_none()
            && self.perf.load_asndata == LoadTime::Always
            && let Err(error) = self.asn_database(dir)
        {
            tracing::debug!(%error, "no ASN database");
        }
        self.asn.clone()
    }

    pub(super) fn ip(&mut self, dir: &Path, value: &str) -> Result<GeoIp> {
        let (code, invert) = selector(value)?;
        let backend = if code == "lan" {
            Backend::Lan
        } else if let Some(country) = self.countries.get(&code) {
            Backend::Country(country.clone())
        } else {
            self.country(dir, code)?
        };
        Ok(GeoIp { backend, invert })
    }

    fn country(&mut self, dir: &Path, code: String) -> Result<Backend> {
        let low_mem = self.perf.geoip_low_mem;
        let mut perf = self.perf;
        if low_mem {
            perf.ip_matcher = IpMatcher::BinarySearch;
        }
        if self.geoip.is_none() {
            self.geoip = Some(match find_file(dir, &["geoip.dat"])? {
                Some(path) => Index::open(&path)?,
                None => Index::default(),
            });
        }
        let name = format!("DST-GEOIP group {code}");
        let when = self.perf.load_geoip;
        let country = if let Some(group) = self.geoip.as_ref().unwrap().group(&code) {
            Lazy::new(when, name, move || {
                let (nets, invert) = read_country(&group.read()?)?;
                Ok(Country {
                    set: IpSet::new_with_perf(nets, &perf),
                    invert,
                })
            })?
        } else {
            const NAMES: [&str; 4] = [
                "Country.mmdb",
                "GeoLite2-Country.mmdb",
                "GeoIP2-Country.mmdb",
                "geoip.mmdb",
            ];
            if !low_mem && let Some(db) = &self.mmdb {
                return Ok(Backend::Mmdb(db.clone(), code));
            }
            let Some(path) = find_file(dir, &NAMES)? else {
                if find_file(dir, &["geoip.dat"])?.is_none() {
                    return Err(missing("geoip.dat", dir));
                }
                bail!("DST-GEOIP group missing from geoip.dat and no MMDB available");
            };
            if !low_mem {
                let db = self.mmdb.insert(lazy_mmdb(when, path)?);
                return Ok(Backend::Mmdb(db.clone(), code));
            }
            check_mmdb(&path)?;
            let code = code.clone();
            Lazy::new(when, name, move || {
                let nets = country_nets(&path, &code)?;
                Ok(Country {
                    set: IpSet::new_with_perf(nets, &perf),
                    invert: false,
                })
            })?
        };
        self.countries.insert(code, country.clone());
        Ok(Backend::Country(country))
    }

    pub(super) fn site(&mut self, dir: &Path, value: &str) -> Result<(Arc<Lazy<DomainSet>>, bool)> {
        let (key, invert) = selector(value)?;
        if let Some(set) = self.sites.get(&key) {
            return Ok((Arc::clone(set), invert));
        }
        let (name, attrs) = attributes(&key)?;
        if self.geosite.is_none() {
            let path =
                find_file(dir, &["geosite.dat"])?.ok_or_else(|| missing("geosite.dat", dir))?;
            self.geosite = Some(Index::open(&path)?);
        }
        let group = self
            .geosite
            .as_ref()
            .unwrap()
            .group(name)
            .context("missing GEOSITE group")?;
        let RoutePerf {
            load_geosite,
            geosite_low_mem,
            domain_matcher,
            ..
        } = self.perf;
        let set = Lazy::new(load_geosite, format!("GEOSITE group {key}"), move || {
            let mut set = DomainSetBuilder::new(geosite_low_mem);
            each_domain(&group.read()?, |domain| {
                if attrs.iter().all(|attr| domain.has_attr(attr)) {
                    ensure!(!domain.value.is_empty(), "empty GEOSITE domain");
                    match domain.kind {
                        0 => set.keywords.push(domain.value.to_ascii_lowercase()),
                        1 => set.regex_patterns.push(domain.value),
                        2 => set.suffix.insert(domain.value.to_ascii_lowercase()),
                        3 => set.full.insert(domain.value.to_ascii_lowercase()),
                        _ => bail!("unknown GEOSITE domain type {}", domain.kind),
                    }
                }
                Ok(())
            })?;
            set.build(domain_matcher)
                .map_err(|_| anyhow::anyhow!("invalid GEOSITE regex"))
        })?;
        self.sites.insert(key, Arc::clone(&set));
        Ok((set, invert))
    }

    /// The groups are small, so they are always loaded at the start.
    pub(super) fn app(&mut self, dir: &Path, value: &str) -> Result<(Arc<AppSet>, bool)> {
        let (key, invert) = selector(value)?;
        if let Some(set) = self.apps.get(&key) {
            return Ok((Arc::clone(set), invert));
        }
        let (name, attrs) = attributes(&key)?;
        if self.geoapp.is_none() {
            let path =
                find_file(dir, &["geoapp.dat"])?.ok_or_else(|| missing("geoapp.dat", dir))?;
            self.geoapp = Some(Index::open(&path)?);
        }
        let group = self.geoapp.as_ref().unwrap().group(name);
        let set = Arc::new(read_apps(
            &group.context("missing GEOAPP group")?.read()?,
            |entry| attrs.iter().all(|attr| entry.has_attr(attr)),
        )?);
        self.apps.insert(key, Arc::clone(&set));
        Ok((set, invert))
    }
}

fn open_mmdb(path: &Path) -> Result<Database> {
    Reader::open_readfile(path).with_context(|| path.display().to_string())
}

fn lazy_mmdb(when: LoadTime, path: PathBuf) -> Result<Arc<Lazy<Database>>> {
    check_mmdb(&path)?;
    Lazy::new(when, path.display().to_string(), move || open_mmdb(&path))
}

/// Finds other files without reading all of it. The metadata is within the last 128 KiB.
fn check_mmdb(path: &Path) -> Result<()> {
    const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
    let read = || {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        file.seek(SeekFrom::Start(size.saturating_sub(128 * 1024)))?;
        let mut end = Vec::new();
        file.read_to_end(&mut end)?;
        std::io::Result::Ok(end)
    };
    let end = read().with_context(|| path.display().to_string())?;
    ensure!(
        end.windows(MARKER.len()).any(|bytes| bytes == MARKER),
        "{} is not an MMDB file",
        path.display()
    );
    Ok(())
}

/// The entries of a `GEOAPP` group that `filter` lets through.
fn read_apps(group: &[u8], filter: impl Fn(&Domain) -> bool) -> Result<AppSet> {
    let mut set = AppSetBuilder::default();
    each_domain(group, |entry| match filter(&entry) {
        true => set.add(entry.kind, entry.value),
        false => Ok(()),
    })?;
    set.build()
}

/// Splits `name@attribute@!attribute`.
fn attributes(key: &str) -> Result<(&str, Vec<String>)> {
    let mut parts = key.split('@');
    let name = parts.next().unwrap_or_default();
    let attrs: Vec<_> = parts.map(|attr| attr.trim().to_owned()).collect();
    ensure!(
        !name.is_empty() && attrs.iter().all(|s| !s.is_empty() && *s != "!"),
        "invalid geo selector"
    );
    Ok((name, attrs))
}

fn selector(value: &str) -> Result<(String, bool)> {
    let code = value.strip_prefix('!').unwrap_or(value);
    ensure!(!code.is_empty(), "missing geo code");
    Ok((code.to_ascii_lowercase(), value.starts_with('!')))
}

/// Databases that were installed with the program are used when the data directory has none.
fn find_file(dir: &Path, names: &[&str]) -> Result<Option<PathBuf>> {
    static PROGRAM_DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    let program_dir =
        PROGRAM_DIR.get_or_init(|| Some(std::env::current_exe().ok()?.parent()?.to_path_buf()));
    find_in(dir, program_dir.as_deref(), names)
}

fn find_in(dir: &Path, program_dir: Option<&Path>, names: &[&str]) -> Result<Option<PathBuf>> {
    if let Some(path) = list_file(dir, names)? {
        return Ok(Some(path));
    }
    // Not every program folder can be read.
    Ok(program_dir.and_then(|dir| list_file(dir, names).ok()?))
}

fn list_file(dir: &Path, names: &[&str]) -> Result<Option<PathBuf>> {
    let files = match fs::read_dir(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        entries => entries
            .with_context(|| dir.display().to_string())?
            .collect::<std::io::Result<Vec<_>>>()?,
    };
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

/// Where the groups of a `.dat` file are. Both formats are a list of messages in field 1, whose
/// field 1 is the code. The groups themselves are only read when they are needed.
#[derive(Default)]
struct Index(HashMap<String, Group>);

#[derive(Clone)]
struct Group {
    /// Stays the same file when an update replaces it.
    file: Arc<(PathBuf, Mutex<File>)>,
    code: String,
    start: u64,
    size: usize,
}

const LIST_ENTRY: u8 = 1 << 3 | 2;

impl Index {
    fn open(path: &Path) -> Result<Self> {
        Self::read(path).with_context(|| path.display().to_string())
    }

    fn read(path: &Path) -> Result<Self> {
        let file = Arc::new((path.to_owned(), Mutex::new(File::open(path)?)));
        let mut input = File::open(path)?;
        let end = input.metadata()?.len();
        let mut groups = HashMap::new();
        let mut start = 0;
        while start < end {
            // The size of the group and the code are in here, unless the code is very long.
            let mut head = [0; 128];
            input.seek(SeekFrom::Start(start))?;
            let mut len = 0;
            while len < head.len() {
                match input.read(&mut head[len..])? {
                    0 => break,
                    n => len += n,
                }
            }
            let mut rest = &head[..len];
            ensure!(rest.first() == Some(&LIST_ENTRY), "not a list of groups");
            rest = &rest[1..];
            let size = decode_varint(&mut rest)?;
            start += (len - rest.len()) as u64;
            ensure!(size <= end - start, "the file is cut off");
            let group = Group {
                file: file.clone(),
                code: String::new(),
                start,
                size: usize::try_from(size)?,
            };
            let code = match first_code(&rest[..rest.len().min(group.size)]) {
                Some(code) => code,
                None => Header::decode(&*group.bytes()?)?.code,
            }
            .to_ascii_lowercase();
            ensure!(!code.is_empty(), "missing group code");
            groups.insert(code.clone(), Group { code, ..group });
            start += size;
        }
        groups.shrink_to_fit();
        Ok(Self(groups))
    }

    fn group(&self, code: &str) -> Option<Group> {
        self.0.get(code).cloned()
    }
}

/// The code if it is at the start, as usual.
fn first_code(mut group: &[u8]) -> Option<String> {
    if *group.first()? != LIST_ENTRY {
        return None;
    }
    group = &group[1..];
    let size = decode_varint(&mut group).ok()?;
    let code = group.get(..usize::try_from(size).ok()?)?;
    std::str::from_utf8(code).ok().map(str::to_owned)
}

impl Group {
    fn bytes(&self) -> Result<Vec<u8>> {
        let mut file = self.file.1.lock().unwrap_or_else(|e| e.into_inner());
        file.seek(SeekFrom::Start(self.start))?;
        let mut bytes = vec![0; self.size];
        file.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn read(&self) -> Result<Vec<u8>> {
        let read = || {
            let bytes = self.bytes()?;
            let same = first_code(&bytes).is_none_or(|code| code.eq_ignore_ascii_case(&self.code));
            ensure!(same, "the file was changed, reload the configuration");
            Ok(bytes)
        };
        read().with_context(|| self.file.0.display().to_string())
    }
}

enum Value<'a> {
    Bytes(&'a [u8]),
    Number(u64),
}

/// Goes through a message without copying its parts.
fn each_field(mut message: &[u8], mut f: impl FnMut(u32, Value<'_>) -> Result<()>) -> Result<()> {
    while !message.is_empty() {
        let (tag, wire_type) = decode_key(&mut message)?;
        match wire_type {
            WireType::Varint => f(tag, Value::Number(decode_varint(&mut message)?))?,
            WireType::LengthDelimited => {
                let size = usize::try_from(decode_varint(&mut message)?)?;
                let (value, rest) = message
                    .split_at_checked(size)
                    .context("the data is cut off")?;
                message = rest;
                f(tag, Value::Bytes(value))?;
            }
            _ => skip_field(wire_type, tag, &mut message, DecodeContext::default())?,
        }
    }
    Ok(())
}

/// The networks, and whether the group has all others instead.
fn read_country(group: &[u8]) -> Result<(Vec<IpNet>, bool)> {
    let (mut nets, mut invert) = (Vec::new(), false);
    each_field(group, |tag, value| {
        match (tag, value) {
            (2, Value::Bytes(cidr)) => nets.push(Cidr::decode(cidr)?.net()?),
            (3, Value::Number(number)) => invert = number != 0,
            _ => {}
        }
        Ok(())
    })?;
    Ok((nets, invert))
}

fn each_domain(group: &[u8], mut f: impl FnMut(Domain) -> Result<()>) -> Result<()> {
    each_field(group, |tag, value| match (tag, value) {
        (2, Value::Bytes(domain)) => f(Domain::decode(domain)?),
        _ => Ok(()),
    })
}

/// Which v2ray-style `.dat` file a payload is expected to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoFileKind {
    Ip,
    Site,
    App,
    Asn,
}

/// Decode a `geoip.dat`, `geosite.dat`, `geoapp.dat` or `ASN.mmdb` candidate without installing it.
/// Rejects anything the router could not load later: non-protobuf payloads,
/// truncated bodies, empty lists, and malformed groups.
pub fn validate_geo_file(path: &Path, kind: GeoFileKind) -> Result<()> {
    if matches!(kind, GeoFileKind::Asn) {
        return validate_asn(path);
    }
    let index = Index::open(path)?;
    ensure!(!index.0.is_empty(), "no geo groups in {}", path.display());
    for (code, group) in index.0 {
        let bytes = group.read()?;
        match kind {
            GeoFileKind::Ip => {
                read_country(&bytes).with_context(|| format!("geo group {code}"))?;
            }
            GeoFileKind::App => {
                read_apps(&bytes, |_| true).with_context(|| format!("GEOAPP group {code}"))?;
            }
            GeoFileKind::Asn => unreachable!("checked above"),
            GeoFileKind::Site => each_domain(&bytes, |domain| {
                ensure!(
                    !domain.value.is_empty() && (0..=3).contains(&domain.kind),
                    "invalid domain"
                );
                Ok(())
            })
            .with_context(|| format!("GEOSITE group {code}"))?,
        }
    }
    Ok(())
}

#[derive(Message)]
struct Header {
    #[prost(string, tag = "1")]
    code: String,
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
            size => bail!("invalid DST-GEOIP address length {size}"),
        };
        Ok(IpNet::new(ip, self.prefix.try_into()?)?)
    }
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

    /// `Domain` with a kind, a value and an attribute.
    fn domain(kind: u8, value: &str, attribute: &str) -> Vec<u8> {
        let mut domain = vec![0x08, kind];
        domain.extend(field(2, value.as_bytes()));
        if !attribute.is_empty() {
            domain.extend(field(3, &field(1, attribute.as_bytes())));
        }
        field(2, &domain)
    }

    fn router(dir: &Path, rules: &[&str], perf: RoutePerf) -> Result<crate::Router> {
        let rules: Vec<_> = rules.iter().map(|rule| rule.to_string()).collect();
        crate::Router::new_with_perf(&rules, dir, perf)
    }

    const ON_DEMAND: RoutePerf = RoutePerf {
        load_geoip: LoadTime::OnDemand,
        load_geosite: LoadTime::OnDemand,
        ..DEFAULT
    };
    const DEFAULT: RoutePerf = RoutePerf {
        ip_matcher: IpMatcher::BinarySearch,
        domain_matcher: crate::DomainMatcher::Fast,
        dir24_8_min_ranges: crate::DIR24_8_MIN_RANGES,
        huge_pages: false,
        route_cache_min: 0,
        route_cache_max: 0,
        route_cache_ttl: std::time::Duration::ZERO,
        dynamic_scaling: false,
        load_asndata: LoadTime::Always,
        load_geoip: LoadTime::Always,
        load_geosite: LoadTime::Always,
        geoip_low_mem: false,
        geosite_low_mem: false,
    };

    #[test]
    fn both_modes_match_the_same_domains() {
        let dir = tempfile::tempdir().unwrap();
        let group = |code: &str, domains: &[Vec<u8>]| {
            let group = [field(1, code.as_bytes()), domains.concat()].concat();
            assert!(group.len() < 0x4000);
            let size = [group.len() as u8 | 0x80, (group.len() >> 7) as u8];
            [&[0x0a][..], &size, &group].concat()
        };
        let long = vec!["x"; 60].join("");
        let file = [
            group(
                "CN",
                &[
                    domain(2, "Example.CN", ""),
                    domain(3, "only.test", "ads"),
                    domain(0, "keyword", ""),
                    domain(1, r"^r[0-9]+\.test$", ""),
                ],
            ),
            group(&long, &[domain(2, "long.test", "")]),
        ];
        fs::write(dir.path().join("geosite.dat"), file.concat()).unwrap();
        let hosts = [
            "example.cn",
            "www.example.cn",
            "badexample.cn",
            "cn",
            "only.test",
            "a.only.test",
            "my-keyword.org",
            "r12.test",
            "r.test",
            "long.test",
            "x.long.test",
        ];
        for load_geosite in [LoadTime::Always, LoadTime::OnDemand] {
            for geosite_low_mem in [false, true] {
                let perf = RoutePerf {
                    load_geosite,
                    geosite_low_mem,
                    ..DEFAULT
                };
                let matches = |rule: &str| {
                    let router = router(dir.path(), &[rule], perf).unwrap();
                    let select = |host: &&str| router.domain_target(host).is_some();
                    hosts.iter().copied().filter(select).collect::<Vec<_>>()
                };
                assert_eq!(
                    matches("GEOSITE,cn,x"),
                    [
                        "example.cn",
                        "www.example.cn",
                        "only.test",
                        "my-keyword.org",
                        "r12.test"
                    ]
                );
                assert_eq!(matches("GEOSITE,cn@ads,x"), ["only.test"]);
                assert_eq!(matches("GEOSITE,!cn@!ads,x").len(), hosts.len() - 4);
                assert_eq!(
                    matches(&format!("GEOSITE,{long},x")),
                    ["long.test", "x.long.test"]
                );
            }
        }
    }

    #[test]
    fn missing_groups_are_errors_at_the_start_and_broken_ones_when_needed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geosite.dat");
        assert!(router(dir.path(), &["GEOSITE,cn,x"], ON_DEMAND).is_err());
        // The second group has a domain that is cut off.
        let broken = field(1, &[field(1, b"BAD"), vec![0x12, 0x20, 1]].concat());
        fs::write(&path, [geosite(), broken].concat()).unwrap();
        assert!(router(dir.path(), &["GEOSITE,us,x"], ON_DEMAND).is_err());
        let rules = ["GEOSITE,cn,good", "GEOSITE,bad,bad", "MATCH,last"];
        assert!(router(dir.path(), &rules, DEFAULT).is_err());
        let router = router(dir.path(), &rules, ON_DEMAND).unwrap();
        // An update puts a new file in its place.
        fs::remove_file(&path).unwrap();
        fs::write(&path, "new").unwrap();
        let target = |host: &str| {
            let ctx = crate::Context {
                host: host.into(),
                ip: None,
                source: "127.0.0.1:1".parse().unwrap(),
                port: 443,
                inbound: String::new(),
                user: None,
                user_id: None,
                network: "tcp".into(),
                process: None,
                origin: Default::default(),
            };
            router.try_select(&ctx, None, None)
        };
        assert_eq!(target("example.com").unwrap().as_deref(), Some("good"));
        for _ in 0..2 {
            // Not the wrong outbound.
            let error = format!("{:#}", target("other.test").unwrap_err());
            assert!(error.contains("GEOSITE group bad"), "{error}");
        }
    }

    #[test]
    fn both_modes_match_the_same_countries() {
        use maxminddb_writer::{Database, paths::IpAddrWithMask};
        let nets = [
            "::1.0.0.0/120",
            "::1.0.2.0/119",
            "::9.0.0.0/104",
            "2001:db8::/33",
            "2400::/12",
        ];
        let codes = ["CN", "us", "CN", "CN", "US"];
        for kind in ["sing-geoip", "GeoLite2-Country"] {
            let dir = tempfile::tempdir().unwrap();
            let mut db = Database::default();
            db.metadata.database_type = kind.into();
            db.metadata.ip_version = maxminddb_writer::metadata::IpVersion::V6;
            for (net, code) in nets.iter().zip(codes) {
                let record = if kind == "sing-geoip" {
                    db.insert_value(code)
                } else {
                    let country = HashMap::from([("iso_code", code)]);
                    db.insert_value(HashMap::from([("country", country)]))
                };
                db.insert_node(net.parse::<IpAddrWithMask>().unwrap(), record.unwrap());
            }
            db.write_to(File::create(dir.path().join("Country.mmdb")).unwrap())
                .unwrap();
            for load_geoip in [LoadTime::Always, LoadTime::OnDemand] {
                for geoip_low_mem in [false, true] {
                    let perf = RoutePerf {
                        load_geoip,
                        geoip_low_mem,
                        ..DEFAULT
                    };
                    let rules = ["DST-GEOIP,cn,cn", "DST-GEOIP,!us,other"];
                    let router = router(dir.path(), &rules, perf).unwrap();
                    let select = |ip: &str| {
                        let ctx = crate::Context {
                            host: ip.into(),
                            ip: ip.parse().ok(),
                            source: "127.0.0.1:1".parse().unwrap(),
                            port: 443,
                            inbound: String::new(),
                            user: None,
                            user_id: None,
                            network: "tcp".into(),
                            process: None,
                            origin: Default::default(),
                        };
                        router.try_select(&ctx, None, None).unwrap()
                    };
                    for (ip, target) in [
                        ("1.0.0.9", Some("cn")),
                        ("::ffff:1.0.0.9", Some("cn")),
                        ("1.0.1.0", Some("other")),
                        ("1.0.3.255", None),
                        ("9.255.0.1", Some("cn")),
                        ("2001:db8::1", Some("cn")),
                        ("2001:db8:8000::1", Some("other")),
                        ("2401::1", None),
                    ] {
                        assert_eq!(select(ip).as_deref(), target, "{kind} {ip} {geoip_low_mem}");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn databases_beside_the_program_are_the_fallback() {
        let (data, program) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let find = || find_in(data.path(), Some(program.path()), &["geosite.dat"]).unwrap();
        assert_eq!(find(), None);
        fs::write(program.path().join("geosite.dat"), "installed").unwrap();
        assert_eq!(find(), Some(program.path().join("geosite.dat")));
        fs::write(data.path().join("GeoSite.dat"), "updated").unwrap();
        assert_eq!(find(), Some(data.path().join("GeoSite.dat")));
        assert_eq!(
            find_in(
                data.path(),
                Some(&program.path().join("none")),
                &["geoip.dat"]
            )
            .unwrap(),
            None
        );
    }
}
