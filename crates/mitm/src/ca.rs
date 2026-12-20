use anyhow::{Context, Result, bail, ensure};
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rusqlite::{Connection, OptionalExtension, params};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::matcher::normalize_host;

const DEFAULT_CERT_CACHE_CAPACITY: usize = 512;
const DEFAULT_CA_COMMON_NAME: &str = "Calibox Local MITM CA";
const DEFAULT_CA_ORG: &str = "Calibox";
const LEAF_VALIDITY_DAYS: i64 = 365;
const LEAF_CLOCK_SKEW_DAYS: i64 = 1;
const LEAF_REFRESH_MARGIN_DAYS: i64 = 1;

static CA_INIT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaSource {
    File,
    CertDb,
}

impl CaSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::CertDb => "cert.db",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CaInfo {
    pub source: String,
    pub common_name: String,
    pub fingerprint: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub ready: bool,
}

struct CacheEntry {
    config: Arc<rustls::ServerConfig>,
    refresh_after: OffsetDateTime,
    last_used: u64,
}

struct BoundedCertCache {
    capacity: usize,
    tick: u64,
    entries: HashMap<String, CacheEntry>,
}

impl BoundedCertCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::with_capacity(capacity.min(64)),
        }
    }

    fn get(&mut self, host: &str, now: OffsetDateTime) -> Option<Arc<rustls::ServerConfig>> {
        if let Some(entry) = self.entries.get(host)
            && now >= entry.refresh_after
        {
            self.entries.remove(host);
            return None;
        }
        let entry = self.entries.get_mut(host)?;
        self.tick = self.tick.wrapping_add(1);
        entry.last_used = self.tick;
        Some(entry.config.clone())
    }

    fn insert(
        &mut self,
        host: String,
        config: Arc<rustls::ServerConfig>,
        refresh_after: OffsetDateTime,
    ) {
        if self.entries.len() >= self.capacity
            && !self.entries.contains_key(&host)
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.tick = self.tick.wrapping_add(1);
        self.entries.insert(
            host,
            CacheEntry {
                config,
                refresh_after,
                last_used: self.tick,
            },
        );
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

struct InFlightGuard<'a> {
    map: &'a Mutex<HashMap<String, Arc<Mutex<()>>>>,
    key: String,
    lock: Arc<Mutex<()>>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.map.lock();
        if let Some(existing) = guard.get(&self.key)
            && Arc::ptr_eq(existing, &self.lock)
            && Arc::strong_count(&self.lock) == 2
        {
            guard.remove(&self.key);
        }
    }
}

pub struct CertificateAuthority {
    ca_cert_pem: String,
    ca_fingerprint: String,
    common_name: String,
    not_before: Option<String>,
    not_after: Option<String>,
    source: CaSource,
    ca_cert: Certificate,
    ca_key: KeyPair,
    cache: Mutex<BoundedCertCache>,
    in_flight: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl CertificateAuthority {
    pub fn load_or_generate(
        ca_cert_path: Option<&Path>,
        ca_key_path: Option<&Path>,
        data_dir: &Path,
    ) -> Result<Self> {
        Self::load_or_generate_with_db(ca_cert_path, ca_key_path, None, data_dir)
    }

    pub fn load_or_generate_with_db(
        ca_cert_path: Option<&Path>,
        ca_key_path: Option<&Path>,
        cert_db_path: Option<&Path>,
        data_dir: &Path,
    ) -> Result<Self> {
        ensure!(
            ca_cert_path.is_some() == ca_key_path.is_some(),
            "ca-cert and ca-key must be specified together"
        );
        if let (Some(cert_path), Some(key_path)) = (ca_cert_path, ca_key_path) {
            let cert_pem = std::fs::read_to_string(cert_path)
                .with_context(|| format!("failed to read MITM CA cert {}", cert_path.display()))?;
            let key_pem = std::fs::read_to_string(key_path)
                .with_context(|| format!("failed to read MITM CA key {}", key_path.display()))?;
            return Self::from_pem_with_meta(cert_pem, &key_pem, CaSource::File, None, None);
        }

        let db_path = resolve_cert_db_path(cert_db_path, data_dir);
        let _init_guard = CA_INIT_LOCK.lock();
        let conn = open_cert_db(&db_path)?;

        let existing: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT cert_pem, key_pem, not_before, not_after
                 FROM ca_certs
                 WHERE active = 1
                 ORDER BY id DESC
                 LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .context("failed to query active MITM CA from cert.db")?;

        if let Some((cert_pem, key_pem, not_before, not_after)) = existing {
            return Self::from_pem_with_meta(
                cert_pem,
                &key_pem,
                CaSource::CertDb,
                Some(not_before),
                Some(not_after),
            );
        }

        let (ca, key_pem, not_before, not_after) = Self::generate_new(CaSource::CertDb)?;
        insert_active_ca(&conn, &ca, &key_pem, &not_before, &not_after)?;
        enforce_db_permissions(&db_path)?;
        Ok(ca)
    }

    pub fn regenerate_in_db(cert_db_path: Option<&Path>, data_dir: &Path) -> Result<Self> {
        let db_path = resolve_cert_db_path(cert_db_path, data_dir);
        let _init_guard = CA_INIT_LOCK.lock();
        let mut conn = open_cert_db(&db_path)?;
        let (ca, key_pem, not_before, not_after) = Self::generate_new(CaSource::CertDb)?;
        let tx = conn
            .transaction()
            .context("failed to begin cert.db rotation transaction")?;
        tx.execute("UPDATE ca_certs SET active = 0 WHERE active = 1", [])
            .context("failed to deactivate previous MITM CA in cert.db")?;
        insert_active_ca(&tx, &ca, &key_pem, &not_before, &not_after)?;
        tx.commit()
            .context("failed to commit MITM CA rotation to cert.db")?;
        enforce_db_permissions(&db_path)?;
        Ok(ca)
    }

    pub fn generate_in_memory() -> Result<Self> {
        Ok(Self::generate_new(CaSource::CertDb)?.0)
    }

    fn generate_new(source: CaSource) -> Result<(Self, String, String, String)> {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .context("failed to generate MITM Root CA key pair")?;
        let mut params = CertificateParams::new(Vec::<String>::new())
            .context("failed to initialize MITM Root CA params")?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = OffsetDateTime::now_utc();
        let nb = now - Duration::days(1);
        let na = now + Duration::days(3650);
        params.not_before = nb;
        params.not_after = na;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, DEFAULT_CA_COMMON_NAME);
        dn.push(DnType::OrganizationName, DEFAULT_CA_ORG);
        params.distinguished_name = dn;

        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed to self-sign MITM Root CA")?;
        let ca_cert_pem = ca_cert.pem();
        let ca_fingerprint = sha256_hex(ca_cert.der().as_ref());
        let key_pem = ca_key.serialize_pem();
        let not_before = nb
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        let not_after = na
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        Ok((
            Self {
                ca_cert_pem,
                ca_fingerprint,
                common_name: DEFAULT_CA_COMMON_NAME.to_owned(),
                not_before: Some(not_before.clone()),
                not_after: Some(not_after.clone()),
                source,
                ca_cert,
                ca_key,
                cache: Mutex::new(BoundedCertCache::new(DEFAULT_CERT_CACHE_CAPACITY)),
                in_flight: Mutex::new(HashMap::new()),
            },
            key_pem,
            not_before,
            not_after,
        ))
    }

    pub fn from_pem(ca_cert_pem: String, ca_key_pem: &str) -> Result<Self> {
        Self::from_pem_with_meta(ca_cert_pem, ca_key_pem, CaSource::File, None, None)
    }

    fn from_pem_with_meta(
        ca_cert_pem: String,
        ca_key_pem: &str,
        source: CaSource,
        not_before: Option<String>,
        not_after: Option<String>,
    ) -> Result<Self> {
        let cert_der = CertificateDer::from_pem_slice(ca_cert_pem.as_bytes())
            .context("invalid MITM CA certificate PEM")?;
        let (subject_dn, common_name, cert_spki_der) =
            extract_subject_dn_and_spki(cert_der.as_ref())
                .context("invalid MITM CA X.509 certificate DER")?;
        let ca_fingerprint = sha256_hex(cert_der.as_ref());
        let ca_key = KeyPair::from_pem(ca_key_pem).context("invalid MITM CA private key PEM")?;

        let key_spki_der = ca_key.public_key_der();
        ensure!(
            cert_spki_der == key_spki_der.as_slice(),
            "MITM CA certificate and private key do not match"
        );

        let mut params = CertificateParams::new(Vec::<String>::new())
            .context("failed to initialize CA params for reload")?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name = subject_dn;

        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed to reconstruct MITM CA signing handle")?;

        Ok(Self {
            ca_cert_pem,
            ca_fingerprint,
            common_name: common_name.unwrap_or_else(|| DEFAULT_CA_COMMON_NAME.to_owned()),
            not_before,
            not_after,
            source,
            ca_cert,
            ca_key,
            cache: Mutex::new(BoundedCertCache::new(DEFAULT_CERT_CACHE_CAPACITY)),
            in_flight: Mutex::new(HashMap::new()),
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_fingerprint_sha256(&self) -> &str {
        &self.ca_fingerprint
    }

    pub fn source(&self) -> CaSource {
        self.source
    }

    pub fn not_before(&self) -> Option<&str> {
        self.not_before.as_deref()
    }

    pub fn not_after(&self) -> Option<&str> {
        self.not_after.as_deref()
    }

    pub fn common_name(&self) -> &str {
        &self.common_name
    }

    pub fn info(&self) -> CaInfo {
        CaInfo {
            source: self.source.as_str().to_owned(),
            common_name: self.common_name.clone(),
            fingerprint: Some(self.ca_fingerprint.clone()),
            not_before: self.not_before.clone(),
            not_after: self.not_after.clone(),
            ready: true,
        }
    }

    pub fn clear_cache(&self) {
        self.cache.lock().entries.clear();
    }

    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let norm = normalize_host(host);
        ensure!(!norm.is_empty(), "empty host for MITM certificate");
        let now = OffsetDateTime::now_utc();
        if let Some(cached) = self.cache.lock().get(&norm, now) {
            return Ok(cached);
        }

        // Singleflight per normalized host: prevents thundering-herd duplicate keygen/signing
        // when a browser opens many parallel TLS connections to the same host.
        let host_lock = {
            let mut map = self.in_flight.lock();
            map.entry(norm.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let in_flight_guard = InFlightGuard {
            map: &self.in_flight,
            key: norm.clone(),
            lock: host_lock,
        };
        let _host_guard = in_flight_guard.lock.lock();

        let now = OffsetDateTime::now_utc();
        if let Some(cached) = self.cache.lock().get(&norm, now) {
            return Ok(cached);
        }

        let (leaf_cert, leaf_key, not_after) = self.generate_leaf_cert(&norm, now)?;
        let cert_chain = vec![leaf_cert.der().clone()];
        let key_der = PrivateKeyDer::try_from(leaf_key.serialize_der())
            .map_err(|e| anyhow::anyhow!("invalid leaf private key DER: {e}"))?;

        let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS versions")?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .context("failed to build MITM rustls ServerConfig")?;
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(server_config);
        let refresh_after = not_after - Duration::days(LEAF_REFRESH_MARGIN_DAYS);
        self.cache.lock().insert(norm, arc.clone(), refresh_after);
        Ok(arc)
    }

    fn generate_leaf_cert(
        &self,
        norm_host: &str,
        now: OffsetDateTime,
    ) -> Result<(Certificate, KeyPair, OffsetDateTime)> {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .context("failed to generate leaf key pair")?;
        let mut params = CertificateParams::new(Vec::<String>::new())
            .context("failed to create leaf certificate params")?;
        params.is_ca = IsCa::NoCa;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, norm_host.to_owned());
        params.distinguished_name = dn;
        if let Ok(ip) = norm_host.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let ia5 = norm_host
                .to_owned()
                .try_into()
                .map_err(|e| anyhow::anyhow!("invalid DNS SAN {norm_host}: {e}"))?;
            params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = now - Duration::days(LEAF_CLOCK_SKEW_DAYS);
        let not_after = now + Duration::days(LEAF_VALIDITY_DAYS);
        params.not_after = not_after;

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("failed to sign leaf cert for {norm_host}"))?;
        Ok((leaf_cert, leaf_key, not_after))
    }

    #[cfg(test)]
    fn cache_len(&self) -> usize {
        self.cache.lock().len()
    }
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn resolve_cert_db_path(cert_db_path: Option<&Path>, data_dir: &Path) -> PathBuf {
    match cert_db_path {
        Some(p) => p.to_path_buf(),
        None => data_dir.join("cert.db"),
    }
}

fn open_cert_db(db_path: &Path) -> Result<Connection> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("failed to create MITM cert.db directory {}", parent.display())
        })?;
    }
    // Pre-create the file with 0600 permissions before SQLite writes any key material.
    #[cfg(unix)]
    if !db_path.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(db_path);
    }
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open MITM cert.db at {}", db_path.display()))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS ca_certs (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             common_name TEXT NOT NULL,
             cert_pem TEXT NOT NULL,
             key_pem TEXT NOT NULL,
             sha256_fingerprint TEXT NOT NULL,
             not_before TEXT NOT NULL,
             not_after TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             active INTEGER NOT NULL DEFAULT 1
         );
         CREATE INDEX IF NOT EXISTS idx_ca_certs_active ON ca_certs(active);",
    )
    .with_context(|| format!("failed to initialize MITM cert.db schema at {}", db_path.display()))?;
    enforce_db_permissions(db_path)?;
    Ok(conn)
}

fn insert_active_ca(
    conn: &Connection,
    ca: &CertificateAuthority,
    key_pem: &str,
    not_before: &str,
    not_after: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO ca_certs (
            common_name, cert_pem, key_pem, sha256_fingerprint,
            not_before, not_after, created_at, active
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)",
        params![
            ca.common_name(),
            ca.ca_cert_pem(),
            key_pem,
            ca.ca_fingerprint_sha256(),
            not_before,
            not_after,
            now_epoch(),
        ],
    )
    .context("failed to persist MITM CA to cert.db")?;
    Ok(())
}

fn enforce_db_permissions(db_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if db_path.exists() {
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to chmod 0600 {}", db_path.display()))?;
        }
        for suffix in ["-wal", "-shm"] {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            let sidecar = PathBuf::from(os);
            if sidecar.exists() {
                let _ = std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
    rest: &'a [u8],
}

/// Minimal ASN.1 DER TLV parser to extract Subject DistinguishedName and SubjectPublicKeyInfo
/// from an X.509 certificate so reloaded Root CAs preserve their exact Issuer DN and verify
/// that the certificate matches the private key.
fn read_tlv_with_raw(input: &[u8]) -> Result<DerTlv<'_>> {
    if input.len() < 2 {
        bail!("truncated DER");
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if (first_len & 0x80) == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            bail!("invalid DER length");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .context("DER length overflow")?;
    if end > input.len() {
        bail!("DER value exceeds buffer");
    }
    Ok(DerTlv {
        tag,
        value: &input[header_len..end],
        raw: &input[..end],
        rest: &input[end..],
    })
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let tlv = read_tlv_with_raw(input)?;
    Ok((tlv.tag, tlv.value, tlv.rest))
}

fn extract_subject_dn_and_spki(
    cert_der: &[u8],
) -> Result<(DistinguishedName, Option<String>, &[u8])> {
    let (tag, cert_seq, _) = read_tlv(cert_der)?;
    ensure!(tag == 0x30, "expected X.509 Certificate SEQUENCE");
    let (tag, mut tbs, _) = read_tlv(cert_seq)?;
    ensure!(tag == 0x30, "expected TBSCertificate SEQUENCE");
    // Optional [0] version
    if tbs.first().copied() == Some(0xa0) {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber, signature, issuer, validity (4 elements)
    for _ in 0..4 {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // subject Name (SEQUENCE of SET of SEQUENCE { OID, value })
    let (tag, mut subject, tbs_after_subject) = read_tlv(tbs)?;
    ensure!(tag == 0x30, "expected Subject Name SEQUENCE");
    let mut dn = DistinguishedName::new();
    let mut common_name = None;
    let mut count = 0usize;
    while !subject.is_empty() {
        let (set_tag, mut rdn_set, rest) = read_tlv(subject)?;
        subject = rest;
        if set_tag != 0x31 {
            continue;
        }
        while !rdn_set.is_empty() {
            let (atv_tag, atv, rdn_rest) = read_tlv(rdn_set)?;
            rdn_set = rdn_rest;
            if atv_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_bytes, val_buf) = read_tlv(atv)?;
            if oid_tag != 0x06 {
                continue;
            }
            let (_, val_bytes, _) = read_tlv(val_buf)?;
            let Ok(val_str) = std::str::from_utf8(val_bytes) else {
                continue;
            };
            // Standard X.520 OIDs: 2.5.4.x -> [0x55, 0x04, x]
            let dn_type = match oid_bytes {
                [0x55, 0x04, 0x03] => {
                    common_name = Some(val_str.to_owned());
                    Some(DnType::CommonName)
                }
                [0x55, 0x04, 0x06] => Some(DnType::CountryName),
                [0x55, 0x04, 0x07] => Some(DnType::LocalityName),
                [0x55, 0x04, 0x08] => Some(DnType::StateOrProvinceName),
                [0x55, 0x04, 0x0a] => Some(DnType::OrganizationName),
                [0x55, 0x04, 0x0b] => Some(DnType::OrganizationalUnitName),
                _ => None,
            };
            if let Some(ty) = dn_type {
                dn.push(ty, val_str);
                count += 1;
            }
        }
    }
    ensure!(count > 0, "X.509 certificate has empty Subject DN");

    // subjectPublicKeyInfo (SEQUENCE)
    let spki = read_tlv_with_raw(tbs_after_subject)?;
    ensure!(spki.tag == 0x30, "expected SubjectPublicKeyInfo SEQUENCE");

    Ok((dn, common_name, spki.raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};

    fn extract_serial_bytes(cert_der: &[u8]) -> Vec<u8> {
        let (_, cert_seq, _) = read_tlv(cert_der).unwrap();
        let (_, mut tbs, _) = read_tlv(cert_seq).unwrap();
        if tbs.first().copied() == Some(0xa0) {
            let (_, _, rest) = read_tlv(tbs).unwrap();
            tbs = rest;
        }
        let (tag, serial, _) = read_tlv(tbs).unwrap();
        assert_eq!(tag, 0x02, "expected INTEGER serialNumber");
        serial.to_vec()
    }

    #[test]
    fn ca_generate_persist_reload_and_verify_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let ca1 = CertificateAuthority::load_or_generate(None, None, dir.path()).unwrap();
        let db_path = dir.path().join("cert.db");
        assert!(db_path.exists());
        assert_eq!(ca1.source(), CaSource::CertDb);
        assert!(ca1.not_before().is_some());
        assert!(ca1.not_after().is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload from cert.db and verify identical PEM + fingerprint.
        let ca2 = CertificateAuthority::load_or_generate(None, None, dir.path()).unwrap();
        assert_eq!(ca1.ca_cert_pem(), ca2.ca_cert_pem());
        assert_eq!(ca1.ca_fingerprint_sha256(), ca2.ca_fingerprint_sha256());
        assert_eq!(ca2.ca_fingerprint_sha256().len(), 64);
        assert_eq!(ca2.source(), CaSource::CertDb);

        // Leaf cert for DNS, IPv4, IPv6, bracketed IPv6, plus cache hit check.
        let cfg_a = ca2.server_config_for_host("api.example.com").unwrap();
        let cfg_a2 = ca2.server_config_for_host("API.EXAMPLE.COM.").unwrap();
        assert!(Arc::ptr_eq(&cfg_a, &cfg_a2));
        let _cfg_v4 = ca2.server_config_for_host("127.0.0.1").unwrap();
        let cfg_v6 = ca2.server_config_for_host("[::1]:443").unwrap();
        let cfg_v6_b = ca2.server_config_for_host("::1").unwrap();
        assert!(Arc::ptr_eq(&cfg_v6, &cfg_v6_b));
        let cfg_v6_full = ca2.server_config_for_host("[2001:0DB8::0001]:443").unwrap();
        let cfg_v6_norm = ca2.server_config_for_host("2001:db8::1").unwrap();
        assert!(Arc::ptr_eq(&cfg_v6_full, &cfg_v6_norm));
        assert_eq!(ca2.cache_len(), 4);

        // Cryptographically verify DNS and IPv6 leaf certs signed by the reloaded CA.
        let now = OffsetDateTime::now_utc();
        let (leaf_dns, _, not_after) = ca2.generate_leaf_cert("api.example.com", now).unwrap();
        let validity_days = (not_after - (now - Duration::days(LEAF_CLOCK_SKEW_DAYS))).whole_days();
        assert!(
            validity_days <= 397,
            "leaf validity {validity_days}d exceeds 397d browser limit"
        );
        let (leaf_v6, _, _) = ca2.generate_leaf_cert("::1", now).unwrap();
        assert_ne!(
            extract_serial_bytes(leaf_dns.der().as_ref()),
            extract_serial_bytes(leaf_v6.der().as_ref()),
            "distinct leaf certs must have unique serial numbers"
        );

        let ca_der = CertificateDer::from_pem_slice(ca1.ca_cert_pem().as_bytes()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        let server_name = ServerName::try_from("api.example.com").unwrap();
        verifier
            .verify_server_cert(leaf_dns.der(), &[], &server_name, &[], UnixTime::now())
            .expect("reloaded CA DNS leaf must verify against original Root CA");
        let ip_name = ServerName::try_from("::1").unwrap();
        verifier
            .verify_server_cert(leaf_v6.der(), &[], &ip_name, &[], UnixTime::now())
            .expect("reloaded CA IPv6 leaf must verify against original Root CA");

        // Rotate CA in cert.db and verify new fingerprint + reload picks rotated CA.
        let ca3 = CertificateAuthority::regenerate_in_db(None, dir.path()).unwrap();
        assert_ne!(ca1.ca_fingerprint_sha256(), ca3.ca_fingerprint_sha256());
        let ca4 = CertificateAuthority::load_or_generate(None, None, dir.path()).unwrap();
        assert_eq!(ca3.ca_fingerprint_sha256(), ca4.ca_fingerprint_sha256());

        // Explicit file-path CA takes precedence over cert.db.
        let (file_ca, file_key, _, _) = CertificateAuthority::generate_new(CaSource::File).unwrap();
        let cert_file = dir.path().join("explicit-ca.crt");
        let key_file = dir.path().join("explicit-ca.key");
        std::fs::write(&cert_file, file_ca.ca_cert_pem()).unwrap();
        std::fs::write(&key_file, &file_key).unwrap();
        let loaded_file = CertificateAuthority::load_or_generate_with_db(
            Some(&cert_file),
            Some(&key_file),
            Some(&db_path),
            dir.path(),
        )
        .unwrap();
        assert_eq!(loaded_file.source(), CaSource::File);
        assert_eq!(
            loaded_file.ca_fingerprint_sha256(),
            file_ca.ca_fingerprint_sha256()
        );
    }

    #[test]
    fn from_pem_rejects_corrupt_der_and_mismatched_key() {
        let (ca1, key1, _, _) = CertificateAuthority::generate_new(CaSource::File).unwrap();
        let (ca2, _key2, _, _) = CertificateAuthority::generate_new(CaSource::File).unwrap();

        // Mismatched cert (ca2) + key (key1) must fail.
        let err = CertificateAuthority::from_pem(ca2.ca_cert_pem().to_owned(), &key1)
            .err()
            .expect("mismatched CA cert and key must be rejected");
        assert!(
            err.to_string().contains("do not match"),
            "unexpected error: {err:#}"
        );

        // Valid PEM armor wrapping corrupt DER must fail.
        let corrupt_pem =
            "-----BEGIN CERTIFICATE-----\nQUFBQQ==\n-----END CERTIFICATE-----\n".to_owned();
        assert!(
            CertificateAuthority::from_pem(corrupt_pem, &key1).is_err(),
            "corrupt DER inside PEM must be rejected"
        );

        // Matched cert + key succeeds.
        assert!(CertificateAuthority::from_pem(ca1.ca_cert_pem().to_owned(), &key1).is_ok());
    }

    #[test]
    fn concurrent_ca_init_and_atomic_key_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cert.db");

        let dir_path = Arc::new(dir.path().to_path_buf());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let p = Arc::clone(&dir_path);
                std::thread::spawn(move || {
                    CertificateAuthority::load_or_generate(None, None, &p)
                        .unwrap()
                        .ca_fingerprint_sha256()
                        .to_owned()
                })
            })
            .collect();
        let fingerprints: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for fp in &fingerprints {
            assert_eq!(fp, &fingerprints[0], "all concurrent inits must agree on CA");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn bounded_cache_true_lru_capacity_and_expiry() {
        let ca = CertificateAuthority::generate_in_memory().unwrap();
        let cfg1 = ca.server_config_for_host("a.test").unwrap();
        let cfg2 = ca.server_config_for_host("b.test").unwrap();
        let cfg3 = ca.server_config_for_host("c.test").unwrap();
        let now = OffsetDateTime::now_utc();
        let future = now + Duration::days(30);

        // Capacity 0 clamps to 1.
        let mut zero_cache = BoundedCertCache::new(0);
        zero_cache.insert("a.test".into(), cfg1.clone(), future);
        zero_cache.insert("b.test".into(), cfg2.clone(), future);
        assert_eq!(zero_cache.len(), 1);
        assert!(zero_cache.get("a.test", now).is_none());
        assert!(zero_cache.get("b.test", now).is_some());

        // True LRU: touch oldest ("a.test") so "b.test" is evicted instead of FIFO.
        let mut lru = BoundedCertCache::new(2);
        lru.insert("a.test".into(), cfg1.clone(), future);
        lru.insert("b.test".into(), cfg2.clone(), future);
        assert!(lru.get("a.test", now).is_some());
        lru.insert("c.test".into(), cfg3.clone(), future);
        assert_eq!(lru.len(), 2);
        assert!(lru.get("a.test", now).is_some(), "LRU must retain recently accessed entry");
        assert!(lru.get("b.test", now).is_none(), "LRU must evict least-recently-used entry");
        assert!(lru.get("c.test", now).is_some());

        // Expired entry is evicted on get.
        let past = now - Duration::seconds(1);
        lru.insert("expired.test".into(), cfg1, past);
        assert!(lru.get("expired.test", now).is_none());
    }

    #[test]
    fn concurrent_leaf_generation_singleflight_deduplicates() {
        let ca = Arc::new(CertificateAuthority::generate_in_memory().unwrap());
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let ca = Arc::clone(&ca);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    ca.server_config_for_host("concurrent.example.com").unwrap()
                })
            })
            .collect();
        let configs: Vec<Arc<rustls::ServerConfig>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        for cfg in &configs {
            assert!(
                Arc::ptr_eq(cfg, &configs[0]),
                "singleflight must return identical ServerConfig Arc for concurrent callers"
            );
        }
        assert!(ca.in_flight.lock().is_empty());
    }
}
