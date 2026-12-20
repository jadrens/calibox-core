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
                            Arc::new(IpSet::new_with_mode(nets, self.perf.ip_matcher)),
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

impl Index {
    fn load(path: &Path) -> Result<Self> {
        let data = Bytes::from(fs::read(path).with_context(|| path.display().to_string())?);
        let list = List::decode(data).with_context(|| path.display().to_string())?;
        let mut index = HashMap::new();
        for entry in list.entries {
            let code = Header::decode(entry.clone())?.code.to_ascii_lowercase();
            ensure!(!code.is_empty(), "missing group code in {}", path.display());
            index.insert(code, entry);
        }
        Ok(Self(index))
    }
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
