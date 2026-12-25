//! Which domain a client got a real address for.
use hickory_proto::{
    op::Message,
    rr::{
        RData,
        rdata::{
            A, AAAA,
            svcb::{IpHint, SvcParamValue},
        },
    },
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

struct Entry {
    domain: Arc<str>,
    expires: Instant,
    seq: u64,
}

#[derive(Default)]
struct State {
    by_ip: HashMap<IpAddr, Entry>,
    /// From the least to the most recently answered address.
    order: BTreeMap<u64, IpAddr>,
    next_seq: u64,
}

/// Domains can share an address. The one that was asked for last wins.
pub(crate) struct Mapping {
    retention: Duration,
    capacity: usize,
    state: Mutex<State>,
}

/// The addresses a client can connect to because of this record.
fn addresses(data: &RData) -> Vec<IpAddr> {
    let v6 = |ip: &AAAA| IpAddr::V6(ip.0).to_canonical();
    let service = match data {
        RData::A(A(ip)) => return vec![IpAddr::V4(*ip)],
        RData::AAAA(ip) => return vec![v6(ip)],
        RData::HTTPS(https) => &https.0,
        RData::SVCB(service) => service,
        _ => return Vec::new(),
    };
    let hints = |(_, value): &(_, SvcParamValue)| match value {
        SvcParamValue::Ipv4Hint(IpHint(ips)) => ips.iter().map(|ip| IpAddr::V4(ip.0)).collect(),
        SvcParamValue::Ipv6Hint(IpHint(ips)) => ips.iter().map(v6).collect(),
        _ => Vec::new(),
    };
    service.svc_params().iter().flat_map(hints).collect()
}

impl Mapping {
    pub(crate) fn new(cache: &crate::Cache) -> Self {
        Self {
            retention: Duration::from_secs(cache.retention.into()),
            capacity: cache.capacity as usize,
            state: Mutex::default(),
        }
    }

    pub(crate) fn same_limits(&self, other: &Self) -> bool {
        self.retention == other.retention && self.capacity == other.capacity
    }

    pub(crate) fn record(&self, answer: &Message, is_real: impl Fn(IpAddr) -> bool) {
        let Some(query) = answer.queries().first() else {
            return;
        };
        let name = query.name().to_ascii().to_ascii_lowercase();
        let domain: Arc<str> = name.trim_end_matches('.').into();
        for ip in answer
            .answers()
            .iter()
            .filter_map(|r| r.data())
            .flat_map(addresses)
        {
            if is_real(ip) {
                self.insert(ip, domain.clone(), Instant::now());
            }
        }
    }

    fn insert(&self, ip: IpAddr, domain: Arc<str>, now: Instant) {
        let state = &mut *self.state.lock();
        let seq = state.next_seq;
        state.next_seq += 1;
        let entry = Entry {
            domain,
            expires: now + self.retention,
            seq,
        };
        if let Some(old) = state.by_ip.insert(ip, entry) {
            state.order.remove(&old.seq);
        }
        state.order.insert(seq, ip);
        if state.by_ip.len() > self.capacity
            && let Some((_, oldest)) = state.order.pop_first()
        {
            state.by_ip.remove(&oldest);
        }
    }

    pub(crate) fn domain(&self, ip: IpAddr) -> Option<String> {
        self.domain_at(ip, Instant::now())
    }

    fn domain_at(&self, ip: IpAddr, now: Instant) -> Option<String> {
        let state = self.state.lock();
        let entry = state.by_ip.get(&ip.to_canonical())?;
        (entry.expires > now).then(|| entry.domain.to_string())
    }

    pub(crate) fn clear(&self) {
        let mut state = self.state.lock();
        state.by_ip.clear();
        state.order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_domain_wins_and_the_oldest_address_is_dropped() {
        let mapping = Mapping::new(&crate::Cache {
            capacity: 2,
            retention: 100,
            ..Default::default()
        });
        let now = Instant::now();
        let ip = |last| IpAddr::from([192, 0, 2, last]);
        mapping.insert(ip(1), "a.example".into(), now);
        mapping.insert(ip(2), "b.example".into(), now);
        mapping.insert(ip(1), "c.example".into(), now);
        mapping.insert(ip(3), "d.example".into(), now);
        let domain = |last| mapping.domain_at(ip(last), now);
        assert_eq!(domain(1).as_deref(), Some("c.example"));
        assert_eq!(domain(2), None);
        assert_eq!(domain(3).as_deref(), Some("d.example"));
        assert!(
            mapping
                .domain("::ffff:192.0.2.3".parse().unwrap())
                .is_some()
        );
        assert_eq!(
            mapping.domain_at(ip(3), now + Duration::from_secs(100)),
            None
        );
        assert_eq!(mapping.state.lock().order.len(), 2);
    }

    #[test]
    fn addresses_in_https_records_are_recorded() {
        use hickory_proto::{
            op::Query,
            rr::{
                Name, Record, RecordType,
                rdata::{
                    HTTPS,
                    svcb::{SVCB, SvcParamKey},
                },
            },
        };
        let name = Name::from_ascii("www.example.").unwrap();
        let hint = SvcParamValue::Ipv4Hint(IpHint(vec![A([192, 0, 2, 1].into())]));
        let service = SVCB::new(1, Name::root(), vec![(SvcParamKey::Ipv4Hint, hint)]);
        let mut answer = Message::new();
        answer.add_query(Query::query(name.clone(), RecordType::HTTPS));
        answer.add_answer(Record::from_rdata(name, 60, RData::HTTPS(HTTPS(service))));
        let mapping = Mapping::new(&crate::Cache::default());
        mapping.record(&answer, |_| true);
        assert_eq!(
            mapping.domain([192, 0, 2, 1].into()).as_deref(),
            Some("www.example")
        );
    }
}
