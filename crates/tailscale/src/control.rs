//! Talks to the control server: logs in, then receives the map of the tailnet and its changes.
use crate::{
    config::Config,
    key::{self, Private, Public},
    map::{Map, RegionId, Response},
    net::{self, Net},
    noise::Handshake,
    state::Identity,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use h2::{RecvStream, client::SendRequest};
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, sync::watch, task::JoinSet, time::timeout};

/// The newest version of the protocol whose duties this client fulfils. Later ones need relaying
/// between peers.
const VERSION: u16 = 119;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// The server sends something at least every minute or two.
const SILENCE: Duration = Duration::from_secs(150);
/// How long the server may wait for the user to log in.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_MESSAGE: usize = 64 * 1024 * 1024;
const WINDOW: u32 = 4 * 1024 * 1024;
const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Status {
    Starting,
    NeedsLogin(String),
    NeedsApproval,
    Running,
    Failed(String),
}

/// What other nodes have to know to reach this one.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Local {
    pub(crate) home: RegionId,
    /// With whether a server on the internet has seen the address.
    pub(crate) endpoints: Vec<(SocketAddr, bool)>,
}

/// The map, and the key with which this node appears in it.
pub(crate) struct Login {
    pub(crate) key: Private,
    pub(crate) map: Map,
}

pub(crate) struct Control {
    pub(crate) config: Arc<Config>,
    pub(crate) net: Arc<RwLock<Net>>,
    pub(crate) identity: Identity,
    pub(crate) disco: Public,
    pub(crate) status: watch::Sender<Status>,
    pub(crate) login: watch::Sender<Option<Arc<Login>>>,
    pub(crate) local: watch::Receiver<Local>,
    /// Changes when the network does.
    pub(crate) network: watch::Receiver<u64>,
}

#[derive(Debug)]
struct Refused(u16, String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the control server answered {}: {}", self.0, self.1)
    }
}

impl std::error::Error for Refused {}

#[derive(Deserialize)]
struct ServerKey {
    #[serde(rename = "publicKey")]
    public: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Registered {
    node_key_expired: bool,
    #[serde(rename = "AuthURL")]
    auth_url: String,
    error: String,
}

/// One connection to the server.
struct Session {
    requests: SendRequest<Bytes>,
    authority: String,
    _tasks: JoinSet<()>,
}

impl Session {
    async fn open(net: &Net, config: &Config, identity: &Identity) -> Result<Self> {
        let mut url = config.control_url.clone();
        url.set_path("/key");
        url.set_query(Some(&format!("v={VERSION}")));
        let answer = net
            .get(&url)
            .await
            .context("cannot get the key of the control server")?;
        let answer: ServerKey =
            serde_json::from_slice(&answer).context("control-url is not a Tailscale server")?;
        let server = key::parse(key::MACHINE, &answer.public)?;

        let (handshake, message) = Handshake::start(identity.machine.clone(), &server, VERSION);
        url.set_path("/ts2021");
        url.set_query(None);
        let header = format!("X-Tailscale-Handshake: {}\r\n", STANDARD.encode(message));
        let protocol = "tailscale-control-protocol";
        let stream = net.upgrade(None, "POST", &url, protocol, &header).await?;
        let mut tasks = JoinSet::new();
        let start = async {
            let mut stream = handshake.finish(stream, &mut tasks).await?;
            // The server may send some JSON before HTTP/2 begins. Its header is as long as that
            // of an HTTP/2 frame.
            let mut first = vec![0; 9];
            stream.read_exact(&mut first).await?;
            if first.starts_with(b"\xff\xff\xffTS") {
                let len = u32::from_be_bytes(first[5..].try_into().unwrap());
                ensure!(len <= 1024 * 1024, "the greeting is too long");
                first = vec![0; len as usize];
                stream.read_exact(&mut first).await?;
                first.clear();
            }
            let (reader, writer) = tokio::io::split(stream);
            let stream = tokio::io::join(std::io::Cursor::new(first).chain(reader), writer);
            let mut builder = h2::client::Builder::new();
            builder
                .initial_window_size(WINDOW)
                .initial_connection_window_size(WINDOW);
            anyhow::Ok(builder.handshake(stream).await?)
        };
        let (requests, connection) = timeout(REQUEST_TIMEOUT, start)
            .await
            .context("the control server does not answer")??;
        tasks.spawn(async move {
            let result = connection.await;
            tracing::debug!(?result, "Tailscale control connection ended");
        });
        Ok(Self {
            requests,
            authority: net::authority(&config.control_url),
            _tasks: tasks,
        })
    }

    async fn post(&self, path: &str, node: &Public, body: &Value) -> Result<RecvStream> {
        let mut requests = self.requests.clone().ready().await?;
        let request = http::Request::post(format!("https://{}{path}", self.authority))
            .header("content-type", "application/json")
            // Lets a load balancer find the right server.
            .header("ts-lb", key::format(key::NODE, node))
            .body(())?;
        let (response, mut stream) = requests.send_request(request, false)?;
        stream.send_data(serde_json::to_vec(body)?.into(), true)?;
        let response = response.await?;
        let status = response.status();
        let mut body = response.into_body();
        if status != http::StatusCode::OK {
            let text = read_all(&mut body).await.unwrap_or_default();
            let text = String::from_utf8_lossy(&text);
            let text = text.trim().chars().take(200).collect();
            bail!(Refused(status.as_u16(), text));
        }
        Ok(body)
    }
}

async fn read_all(body: &mut RecvStream) -> Result<Vec<u8>> {
    let mut all = Vec::new();
    while let Some(data) = body.data().await {
        let data = data?;
        body.flow_control().release_capacity(data.len())?;
        ensure!(
            all.len() + data.len() <= MAX_MESSAGE,
            "the answer is too long"
        );
        all.extend(data);
    }
    Ok(all)
}

impl Control {
    /// Stays connected until the task is stopped.
    pub(crate) async fn run(mut self) {
        let mut must_login = true;
        let mut backoff = Duration::from_secs(1);
        loop {
            let started = tokio::time::Instant::now();
            let error = match self.session(&mut must_login).await {
                Ok(()) => None,
                Err(error) => {
                    // The server does not know this node any more.
                    let refused = error.downcast_ref::<Refused>();
                    must_login |= refused.is_some_and(|r| (400..500).contains(&r.0));
                    Some(format!("{error:#}"))
                }
            };
            if started.elapsed() > MAX_BACKOFF {
                backoff = Duration::from_secs(1);
            }
            if let Some(error) = error {
                if self.login.borrow().is_none() {
                    let status = Status::Failed(error);
                    // Once is enough for the same error.
                    if *self.status.borrow() != status
                        && let Status::Failed(error) = &status
                    {
                        tracing::warn!(%error, "Tailscale login failed");
                    }
                    self.status.send_replace(status);
                } else {
                    tracing::debug!(%error, "Tailscale control connection lost");
                }
            }
            tokio::select! {
                () = tokio::time::sleep(backoff.mul_f64(rand::Rng::gen_range(&mut rand::thread_rng(), 0.7..1.3))) => {
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
                Ok(()) = self.network.changed() => backoff = Duration::from_secs(1),
            }
        }
    }

    fn host_info(&self) -> Value {
        let os = match std::env::consts::OS {
            "macos" => "macOS",
            "ios" => "iOS",
            other => other,
        };
        let local = self.local.borrow();
        json!({
            "IPNVersion": concat!("1.86.0-calibox-", env!("CARGO_PKG_VERSION")),
            "OS": os,
            "Hostname": self.config.hostname,
            "NetInfo": {
                "PreferredDERP": local.home,
                "WorkingUDP": local.endpoints.iter().any(|(_, seen)| *seen),
            },
        })
    }

    async fn register(
        &self,
        session: &Session,
        old: Option<&Public>,
        auth_key: Option<&str>,
        followup: &str,
    ) -> Result<Registered> {
        let node = self.identity.node.public();
        let mut request = json!({
            "Version": VERSION,
            "NodeKey": key::format(key::NODE, &node),
            "OldNodeKey": key::format(key::NODE, old.unwrap_or(&[0; 32])),
            "NLKey": format!("nlpub:{}", "0".repeat(64)),
            "Expiry": "0001-01-01T00:00:00Z",
            "Followup": followup,
            "Hostinfo": self.host_info(),
            "Ephemeral": self.config.ephemeral,
        });
        if let Some(key) = auth_key {
            request["Auth"] = json!({ "AuthKey": key });
        }
        let limit = if followup.is_empty() {
            REQUEST_TIMEOUT
        } else {
            LOGIN_TIMEOUT
        };
        let exchange = async {
            let mut body = session.post("/machine/register", &node, &request).await?;
            read_all(&mut body).await
        };
        let answer = timeout(limit, exchange)
            .await
            .context("login timed out")??;
        let answer: Registered = serde_json::from_slice(&answer)?;
        ensure!(answer.error.is_empty(), "login refused: {}", answer.error);
        Ok(answer)
    }

    async fn log_in(&mut self, session: &Session) -> Result<()> {
        let mut old = None;
        let mut auth_key = None;
        let mut followup = String::new();
        loop {
            let answer = self
                .register(session, old.as_ref(), auth_key, &followup)
                .await?;
            if answer.node_key_expired {
                ensure!(old.is_none(), "the control server refuses every key");
                old = Some(self.identity.node.public());
                self.identity.node = Private::random();
                self.identity.save()?;
                followup.clear();
            } else if answer.auth_url.is_empty() {
                return Ok(());
            } else if auth_key.is_none() && self.config.auth_key.is_some() {
                // Only used when needed, because it may be valid only once.
                auth_key = self.config.auth_key.as_deref();
            } else {
                if followup != answer.auth_url {
                    tracing::warn!(url = %answer.auth_url, "open this address to log in to Tailscale");
                    followup.clone_from(&answer.auth_url);
                    self.status
                        .send_replace(Status::NeedsLogin(answer.auth_url));
                }
            }
        }
    }

    fn map_request(&self, stream: bool) -> Value {
        let local = self.local.borrow();
        let (endpoints, types): (Vec<_>, Vec<_>) = (local.endpoints.iter())
            .map(|(address, seen)| (address.to_string(), if *seen { 2 } else { 1 }))
            .unzip();
        json!({
            "Version": VERSION,
            "KeepAlive": true,
            "NodeKey": key::format(key::NODE, &self.identity.node.public()),
            "DiscoKey": key::format(key::DISCO, &self.disco),
            "Stream": stream,
            "OmitPeers": !stream,
            "Hostinfo": self.host_info(),
            "Endpoints": endpoints,
            "EndpointTypes": types,
        })
    }

    async fn session(&mut self, must_login: &mut bool) -> Result<()> {
        let net = self.net.read().clone();
        self.network.mark_unchanged();
        let session = Session::open(&net, &self.config, &self.identity).await?;
        if *must_login {
            self.log_in(&session).await?;
            *must_login = false;
        }
        let node = self.identity.node.public();
        self.local.mark_unchanged();
        let request = self.map_request(true);
        let mut body = timeout(
            REQUEST_TIMEOUT,
            session.post("/machine/map", &node, &request),
        )
        .await
        .context("no map of the tailnet in time")??;
        let mut map = Map::default();
        let mut buffer = Vec::new();
        loop {
            tokio::select! {
                data = timeout(SILENCE, body.data()) => {
                    let Some(data) = data.context("the control server is silent")? else {
                        return Ok(());
                    };
                    let data = data?;
                    body.flow_control().release_capacity(data.len())?;
                    buffer.extend_from_slice(&data);
                    while let Some(message) = next_message(&mut buffer)? {
                        self.receive(&mut map, &message)?;
                    }
                }
                Ok(()) = self.local.changed() => {
                    let request = self.map_request(false);
                    let update = async {
                        let mut body = session.post("/machine/map", &node, &request).await?;
                        read_all(&mut body).await
                    };
                    timeout(REQUEST_TIMEOUT, update).await.context("the update timed out")??;
                }
                Ok(()) = self.network.changed() => return Ok(()),
            }
        }
    }

    fn receive(&self, map: &mut Map, message: &[u8]) -> Result<()> {
        let response: Response =
            serde_json::from_slice(message).context("unexpected map of the tailnet")?;
        if response.keep_alive {
            return Ok(());
        }
        let was_locked = map.locked;
        map.update(response);
        if map.locked && !was_locked {
            tracing::warn!(
                "Tailnet Lock is on. This client does not check signatures, and has to be signed by hand"
            );
        }
        if map.own.expired {
            bail!(Refused(401, "the node key has expired".into()));
        }
        let status = if map.own.machine_authorized {
            Status::Running
        } else {
            Status::NeedsApproval
        };
        if *self.status.borrow() != status {
            tracing::info!(?status, name = %map.own.dns_name(), peers = map.peers.len(), "Tailscale");
        }
        self.login.send_replace(Some(Arc::new(Login {
            key: self.identity.node.clone(),
            map: map.clone(),
        })));
        self.status.send_replace(status);
        Ok(())
    }
}

/// Every message comes after its length.
fn next_message(buffer: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    let Some(len) = buffer.first_chunk::<4>() else {
        return Ok(None);
    };
    let len = u32::from_le_bytes(*len) as usize;
    ensure!(len <= MAX_MESSAGE, "the map of the tailnet is too large");
    if buffer.len() < 4 + len {
        return Ok(None);
    }
    let rest = buffer.split_off(4 + len);
    let mut message = std::mem::replace(buffer, rest);
    message.drain(..4);
    Ok(Some(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_the_stream_into_messages() {
        let mut buffer = Vec::new();
        for text in ["{}", "", "abc"] {
            buffer.extend((text.len() as u32).to_le_bytes());
            buffer.extend(text.as_bytes());
        }
        let last = buffer.pop().unwrap();
        assert_eq!(next_message(&mut buffer).unwrap().unwrap(), b"{}");
        assert_eq!(next_message(&mut buffer).unwrap().unwrap(), b"");
        assert_eq!(next_message(&mut buffer).unwrap(), None);
        buffer.push(last);
        assert_eq!(next_message(&mut buffer).unwrap().unwrap(), b"abc");
        assert!(next_message(&mut vec![255; 8]).is_err());
    }
}
