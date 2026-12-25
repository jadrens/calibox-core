//! `prefer-quic`: tells clients which sites accept HTTP/3, so that they start with QUIC.
//!
//! A client learns it from the HTTPS record (RFC 9460) before it connects. The answer comes from a
//! handshake through the outbound that carries the site, so it also covers what is on the way.
use crate::{
    QueryNode,
    dial::{Dial, Peer},
    upstream::build_tls_config,
};
use anyhow::{Context, Result, anyhow, ensure};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{
            HTTPS, SVCB,
            svcb::{Alpn, SvcParamKey, SvcParamValue},
        },
    },
};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, timeout},
};

/// Returns the outbound of connections to a domain if it prefers QUIC. Set by the engine.
pub type PreferQuic = dyn Fn(&str) -> Option<QueryNode> + Send + Sync;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// A client connects without the record if it takes much longer than the addresses.
const ANSWER_TIMEOUT: Duration = Duration::from_millis(300);
const VALID: Duration = Duration::from_secs(600);
/// A handshake can also fail because the network was slow.
const RETRY: Duration = Duration::from_secs(120);
const RECORD_TTL: u32 = 300;
const MAX_SITES: usize = 4096;
const MAX_HANDSHAKES: usize = 16;

struct Site {
    node: Arc<str>,
    accepts: watch::Receiver<Option<bool>>,
    until: Instant,
    /// When a client was last told.
    told: Option<Instant>,
}

pub(crate) struct QuicSites {
    find: OnceLock<Box<PreferQuic>>,
    client: OnceLock<quinn::ClientConfig>,
    sites: Arc<Mutex<HashMap<String, Site>>>,
    handshakes: Arc<Semaphore>,
}

impl Default for QuicSites {
    fn default() -> Self {
        Self {
            find: OnceLock::new(),
            client: OnceLock::new(),
            sites: Arc::default(),
            handshakes: Arc::new(Semaphore::new(MAX_HANDSHAKES)),
        }
    }
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn client_config(tls: Arc<rustls::ClientConfig>) -> Result<quinn::ClientConfig> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|error| anyhow!("invalid QUIC TLS config: {error}"))?;
    Ok(quinn::ClientConfig::new(Arc::new(crypto)))
}

/// Whether the server completes a handshake for HTTP/3.
async fn handshake(host: &str, node: QueryNode, config: quinn::ClientConfig) -> Result<()> {
    let dial = Dial {
        node: Some(node),
        ..Dial::default()
    };
    let (endpoint, remote) = dial
        .quic_endpoint(&Peer::Name(host.to_owned(), 443))
        .await?;
    let connection = endpoint.connect_with(config, remote, host)?.await?;
    connection.close(quinn::VarInt::from_u32(0x100), b""); // H3_NO_ERROR
    let _ = timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    Ok(())
}

impl QuicSites {
    pub(crate) fn set_find(&self, find: Box<PreferQuic>) {
        let _ = self.find.set(find);
    }

    pub(crate) fn flush(&self) {
        self.sites.lock().clear();
    }

    /// Checks every site again when it is asked for, because the network is another one.
    pub(crate) fn expire(&self) {
        let now = Instant::now();
        self.sites
            .lock()
            .values_mut()
            .for_each(|site| site.until = now);
    }

    fn client(&self) -> Result<quinn::ClientConfig> {
        if let Some(config) = self.client.get() {
            return Ok(config.clone());
        }
        let config = client_config(build_tls_config(None, false, vec![b"h3".to_vec()])?)?;
        Ok(self.client.get_or_init(|| config).clone())
    }

    /// The result for a site, which may still be on its way. Starts a handshake if there is none.
    /// A site that accepted HTTP/3 before keeps that result until the new one is known.
    fn check(&self, host: &str, node: QueryNode) -> Result<watch::Receiver<Option<bool>>> {
        let now = Instant::now();
        let mut sites = self.sites.lock();
        let before = sites.get(host).filter(|site| site.node == node.name);
        if let Some(site) = before.filter(|site| site.until > now) {
            return Ok(site.accepts.clone());
        }
        let known = before.and_then(|site| site.accepts.borrow().filter(|accepts| *accepts));
        let told = before.and_then(|site| site.told);
        if before.is_none() && sites.len() >= MAX_SITES {
            sites.retain(|_, site| site.until > now);
            ensure!(sites.len() < MAX_SITES, "too many sites");
        }
        let config = self.client()?;
        let (result, accepts) = watch::channel(known);
        let site = Site {
            node: node.name.clone(),
            accepts: accepts.clone(),
            until: now + VALID,
            told,
        };
        sites.insert(host.to_owned(), site);
        let (host, handshakes) = (host.to_owned(), self.handshakes.clone());
        let (all, own) = (self.sites.clone(), accepts.clone());
        tokio::spawn(async move {
            let _permit = handshakes.acquire_owned().await;
            let done = timeout(HANDSHAKE_TIMEOUT, handshake(&host, node, config)).await;
            let done = done.context("timed out").and_then(|done| done);
            match &done {
                Ok(()) => tracing::debug!(%host, "site accepts HTTP/3"),
                Err(error) => tracing::debug!(%host, %error, "site does not accept HTTP/3"),
            }
            if done.is_err()
                && let Some(site) = all.lock().get_mut(&host)
                && site.accepts.same_channel(&own)
            {
                site.until = site.until.min(Instant::now() + RETRY);
            }
            let _ = result.send(Some(done.is_ok()));
        });
        Ok(accepts)
    }

    /// Whether a client that asked for the record connects with QUIC now.
    pub(crate) fn told(&self, host: &str) -> bool {
        if self.find.get().is_none() {
            return false;
        }
        let sites = self.sites.lock();
        let site = sites.get(&normalize(host));
        let told = site
            .filter(|site| *site.accepts.borrow() == Some(true))
            .and_then(|s| s.told);
        told.is_some_and(|at| at.elapsed() < Duration::from_secs(RECORD_TTL.into()))
    }

    /// Adds the HTTPS record if the site accepts HTTP/3 and has no such record.
    pub(crate) async fn complete(&self, request: &Message, response: &mut Message) {
        let ([query], Some(find)) = (request.queries(), self.find.get()) else {
            return;
        };
        if query.query_type() != RecordType::HTTPS
            || query.query_class() != DNSClass::IN
            || response.response_code() != ResponseCode::NoError
        {
            return;
        }
        let host = normalize(&query.name().to_ascii());
        // `_8443._https.example.org` is for another port.
        if host.starts_with('_') || !host.contains('.') {
            return;
        }
        let record = |record: &Record| match record.data() {
            Some(RData::HTTPS(https)) => Some(https.clone()),
            _ => None,
        };
        let own: Vec<_> = response.answers().iter().filter_map(record).collect();
        if !own.is_empty() && !own.iter().any(offers_h3) {
            return;
        }
        let Some(node) = find(&host) else { return };
        let mut accepts = match self.check(&host, node) {
            Ok(accepts) => accepts,
            Err(error) => {
                tracing::debug!(%host, %error, "HTTP/3 was not checked");
                return;
            }
        };
        let answer = timeout(ANSWER_TIMEOUT, accepts.wait_for(Option::is_some)).await;
        if !matches!(answer, Ok(Ok(accepts)) if *accepts == Some(true)) {
            return;
        }
        if own.is_empty() {
            // The record belongs to the last name of a CNAME chain.
            let alias = |record: &Record| match record.data() {
                Some(RData::CNAME(name)) => Some(name.0.clone()),
                _ => None,
            };
            let owner = response.answers().iter().rev().find_map(alias);
            let owner = owner.unwrap_or_else(|| query.name().clone());
            response.add_answer(Record::from_rdata(
                owner,
                RECORD_TTL,
                RData::HTTPS(h3_record()),
            ));
            // They say that there is no record.
            response.take_name_servers();
            response.set_authentic_data(false);
        }
        if let Some(site) = self.sites.lock().get_mut(&host) {
            site.told = Some(Instant::now());
        }
    }
}

fn h3_record() -> HTTPS {
    let alpn = Alpn(vec!["h3".to_owned(), "h2".to_owned()]);
    let params = vec![(SvcParamKey::Alpn, SvcParamValue::Alpn(alpn))];
    HTTPS(SVCB::new(1, Name::root(), params))
}

fn offers_h3(record: &HTTPS) -> bool {
    record.svc_params().iter().any(|(_, value)| match value {
        SvcParamValue::Alpn(alpn) => alpn.0.iter().any(|alpn| alpn == "h3"),
        _ => false,
    })
}

#[cfg(test)]
mod tests;
