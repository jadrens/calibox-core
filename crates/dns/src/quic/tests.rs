use super::*;
use crate::{Config, Resolver};
use calibox_transport::{Flow, Handler, Stream, udp::Association};
use hickory_proto::op::Query;
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

/// Sends everything to one address, like the outbound of the site.
struct To(SocketAddr, AtomicUsize);

#[async_trait::async_trait]
impl Handler for To {
    async fn connect(&self, _: Flow) -> Result<Stream> {
        anyhow::bail!("TCP")
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        assert_eq!(flow.target.port, 443);
        self.1.fetch_add(1, Relaxed);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(self.0).await?;
        Ok(Some(Box::new(calibox_transport::udp::Connected(socket))))
    }
}

/// A QUIC server for `*.example.org` with this ALPN, and a client that trusts it.
fn server(alpn: &str) -> (quinn::Endpoint, quinn::ClientConfig) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["*.example.org".to_owned()]).unwrap();
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
    tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let accepting = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    connection.closed().await;
                }
            });
        }
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    (endpoint, client_config(Arc::new(tls)).unwrap())
}

/// A resolver with Fake-IP and `dns-filter`, whose sites below `example.org` prefer QUIC.
fn resolver(client: quinn::ClientConfig, node: Arc<To>) -> Resolver {
    let config: Config = serde_json::from_value(serde_json::json!({
        "enable": true, "ns": ["127.0.0.1:1"], "dns-filter": ["DOMAIN,blocked.example.org"],
    }))
    .unwrap();
    let blocked: crate::CompileRules<'_> = &|_, _| {
        Ok(Arc::new(|name, _| {
            name.starts_with("blocked.").then_some(0)
        }))
    };
    let resolver = Resolver::new_with_perf(config, "", None, Default::default(), blocked).unwrap();
    let _ = resolver.quic.client.set(client);
    resolver.set_prefer_quic(Box::new(move |name| {
        let handler: Arc<dyn Handler> = node.clone();
        name.ends_with("example.org").then(|| QueryNode {
            name: "LAB".into(),
            handler,
            remote_dns: false,
        })
    }));
    resolver
}

async fn ask(resolver: &Resolver, name: &str, kind: RecordType) -> Message {
    let mut request = Message::new();
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    let answer = resolver.exchange(request.to_vec().unwrap()).await.unwrap();
    Message::from_vec(&answer).unwrap()
}

/// Waits until the handshake with `www.example.org` is over. An answer does not wait that long on
/// a slow machine.
async fn handshake_done(resolver: &Resolver) {
    ask(resolver, "www.example.org.", RecordType::HTTPS).await;
    let mut accepts = resolver.quic.sites.lock()["www.example.org"]
        .accepts
        .clone();
    accepts.wait_for(Option::is_some).await.unwrap();
}

fn has_h3(answer: &Message) -> bool {
    let https = |record: &Record| matches!(record.data(), Some(RData::HTTPS(r)) if offers_h3(r));
    answer.answers().iter().any(https)
}

#[tokio::test]
async fn sites_with_http3_get_a_record() {
    let (endpoint, client) = server("h3");
    let node = Arc::new(To(endpoint.local_addr().unwrap(), AtomicUsize::new(0)));
    let resolver = resolver(client, node.clone());
    assert!(!resolver.told_quic("www.example.org"));
    handshake_done(&resolver).await;
    let first = ask(&resolver, "www.example.org.", RecordType::HTTPS).await;
    assert!(has_h3(&first), "{first:?}");
    assert_eq!(first.answers().len(), 1);
    assert!(has_h3(
        &ask(&resolver, "WWW.example.org.", RecordType::HTTPS).await
    ));
    assert_eq!(node.1.load(Relaxed), 1, "the result is remembered");
    assert!(resolver.told_quic("www.example.org"));

    // Only this query type and only names of the outbound.
    assert!(!has_h3(
        &ask(&resolver, "a.example.org.", RecordType::A).await
    ));
    assert!(!has_h3(
        &ask(&resolver, "_8443._https.example.org.", RecordType::HTTPS).await
    ));
    assert!(!has_h3(
        &ask(&resolver, "www.example.com.", RecordType::HTTPS).await
    ));
    assert!(!has_h3(
        &ask(&resolver, "blocked.example.org.", RecordType::HTTPS).await
    ));
    assert_eq!(node.1.load(Relaxed), 1);

    // On another network it is checked again, and the client does not wait for that.
    endpoint.close(quinn::VarInt::from_u32(0), b"");
    resolver.on_network_changed();
    assert!(has_h3(
        &ask(&resolver, "www.example.org.", RecordType::HTTPS).await
    ));
    let mut accepts = resolver.quic.sites.lock()["www.example.org"]
        .accepts
        .clone();
    accepts
        .wait_for(|accepts| *accepts == Some(false))
        .await
        .unwrap();
    assert_eq!(node.1.load(Relaxed), 2);
    assert!(!resolver.told_quic("www.example.org"));
    assert!(!has_h3(
        &ask(&resolver, "www.example.org.", RecordType::HTTPS).await
    ));
    resolver.flush_dns();
    assert!(resolver.quic.sites.lock().is_empty());
}

#[tokio::test]
async fn sites_without_http3_get_no_record() {
    let (endpoint, client) = server("other");
    let node = Arc::new(To(endpoint.local_addr().unwrap(), AtomicUsize::new(0)));
    let resolver = resolver(client.clone(), node);
    handshake_done(&resolver).await;
    let answer = ask(&resolver, "www.example.org.", RecordType::HTTPS).await;
    assert!(answer.answers().is_empty());
    assert!(!resolver.told_quic("www.example.org"));
    let until = resolver.quic.sites.lock()["www.example.org"].until;
    assert!(
        until <= Instant::now() + RETRY,
        "a failure is tried again sooner"
    );

    // Nothing answers: the client does not wait for the handshake to time out.
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let node = Arc::new(To(silent.local_addr().unwrap(), AtomicUsize::new(0)));
    let resolver = super::tests::resolver(client, node);
    let start = Instant::now();
    let answer = ask(&resolver, "www.example.org.", RecordType::HTTPS).await;
    assert!(answer.answers().is_empty());
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn existing_records_and_aliases_are_respected() {
    let (endpoint, client) = server("h3");
    let node = Arc::new(To(endpoint.local_addr().unwrap(), AtomicUsize::new(0)));
    let resolver = resolver(client, node);
    let name = Name::from_ascii("www.example.org.").unwrap();
    let mut request = Message::new();
    request.add_query(Query::query(name.clone(), RecordType::HTTPS));

    let own = |alpn: &str| {
        let alpn = SvcParamValue::Alpn(Alpn(vec![alpn.to_owned()]));
        let record = HTTPS(SVCB::new(1, Name::root(), vec![(SvcParamKey::Alpn, alpn)]));
        let mut response = Message::new();
        response.add_answer(Record::from_rdata(name.clone(), 60, RData::HTTPS(record)));
        response
    };
    let mut response = own("h2");
    resolver.quic.complete(&request, &mut response).await;
    assert!(!has_h3(&response) && !resolver.told_quic("www.example.org"));
    handshake_done(&resolver).await;
    let mut response = own("h3");
    resolver.quic.complete(&request, &mut response).await;
    assert_eq!(response.answers().len(), 1);
    assert!(resolver.told_quic("www.example.org"));

    let alias = Name::from_ascii("cdn.example.net.").unwrap();
    let cname = RData::CNAME(hickory_proto::rr::rdata::CNAME(alias.clone()));
    let mut response = Message::new();
    response.add_answer(Record::from_rdata(name, 60, cname));
    resolver.quic.complete(&request, &mut response).await;
    assert_eq!(response.answers()[1].name(), &alias);
}
