//! The encrypted connection to the control server: Noise IK, then records of up to 4 KiB.
use crate::key::{Private, Public};
use anyhow::{Context, Result, bail, ensure};
use blake2::{Blake2s256, Digest};
use calibox_transport::Stream;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::SimpleHkdf;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    task::JoinSet,
};

const PROTOCOL: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const INITIATION: u8 = 1;
const RESPONSE: u8 = 2;
const ERROR: u8 = 3;
const RECORD: u8 = 4;
const TAG: usize = 16;
const MAX_RECORD: usize = 4096;
const MAX_DATA: usize = MAX_RECORD - 3 - TAG;

/// The state of a handshake: the hash of everything so far, and the chaining key.
struct Symmetric {
    hash: [u8; 32],
    chain: [u8; 32],
}

impl Symmetric {
    fn mix_hash(&mut self, data: &[u8]) {
        let hash = Blake2s256::new().chain_update(self.hash);
        self.hash = hash.chain_update(data).finalize().into();
    }

    fn expand(&self, secret: &[u8]) -> ([u8; 32], [u8; 32]) {
        let mut out = [0; 64];
        SimpleHkdf::<Blake2s256>::new(Some(&self.chain), secret)
            .expand(&[], &mut out)
            .expect("64 bytes are not too long");
        let (a, b) = out.split_at(32);
        (a.try_into().unwrap(), b.try_into().unwrap())
    }

    /// Every key encrypts one message only, so the nonce is always zero.
    fn mix_key(&mut self, secret: [u8; 32]) -> ChaCha20Poly1305 {
        let (chain, key) = self.expand(&secret);
        self.chain = chain;
        ChaCha20Poly1305::new(&key.into())
    }

    fn encrypt(&mut self, cipher: &ChaCha20Poly1305, msg: &[u8]) -> Vec<u8> {
        let payload = Payload {
            msg,
            aad: &self.hash,
        };
        let sealed = cipher.encrypt(&Nonce::default(), payload);
        let sealed = sealed.expect("handshake messages are short");
        self.mix_hash(&sealed);
        sealed
    }

    fn decrypt(&mut self, cipher: &ChaCha20Poly1305, msg: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload {
            msg,
            aad: &self.hash,
        };
        let opened = cipher.decrypt(&Nonce::default(), payload);
        let opened = opened.map_err(|_| anyhow::anyhow!("wrong key"))?;
        self.mix_hash(msg);
        Ok(opened)
    }
}

pub(crate) struct Handshake {
    state: Symmetric,
    machine: Private,
    ephemeral: Private,
}

impl Handshake {
    /// Returns the first message too, which travels in the HTTP request.
    pub(crate) fn start(machine: Private, control: &Public, version: u16) -> (Self, Vec<u8>) {
        let hash: [u8; 32] = Blake2s256::digest(PROTOCOL).into();
        let mut state = Symmetric { hash, chain: hash };
        state.mix_hash(format!("Tailscale Control Protocol v{version}").as_bytes());
        state.mix_hash(control);

        let ephemeral = Private::random();
        let mut message = version.to_be_bytes().to_vec();
        message.push(INITIATION);
        message.extend(96u16.to_be_bytes());
        message.extend(ephemeral.public());
        state.mix_hash(&ephemeral.public());
        let cipher = state.mix_key(ephemeral.exchange(control));
        message.extend(state.encrypt(&cipher, &machine.public()));
        let cipher = state.mix_key(machine.exchange(control));
        message.extend(state.encrypt(&cipher, &[]));
        let handshake = Self {
            state,
            machine,
            ephemeral,
        };
        (handshake, message)
    }

    /// Reads the answer of the server. The connection lasts as long as the tasks.
    pub(crate) async fn finish(
        mut self,
        mut stream: Stream,
        tasks: &mut JoinSet<()>,
    ) -> Result<DuplexStream> {
        let mut header = [0; 3];
        stream.read_exact(&mut header).await?;
        let mut body = vec![0; u16::from_be_bytes([header[1], header[2]]).into()];
        stream.read_exact(&mut body).await?;
        match header[0] {
            RESPONSE => ensure!(
                body.len() == 32 + TAG,
                "wrong length of the handshake answer"
            ),
            ERROR => bail!("handshake refused: {}", String::from_utf8_lossy(&body)),
            other => bail!("unexpected handshake message {other}"),
        }
        let (key, tag) = body.split_at(32);
        let key: Public = key.try_into().unwrap();
        self.state.mix_hash(&key);
        self.state.mix_key(self.ephemeral.exchange(&key));
        let cipher = self.state.mix_key(self.machine.exchange(&key));
        self.state
            .decrypt(&cipher, tag)
            .context("the control server has a different key")?;
        let (send, receive) = self.state.expand(&[]);

        let (near, far) = tokio::io::duplex(64 * 1024);
        let (from_h2, to_h2) = tokio::io::split(far);
        let (reader, writer) = tokio::io::split(stream);
        tasks.spawn(async move {
            // When one direction ends, HTTP/2 has to notice, so both must end.
            let result = tokio::select! {
                result = encrypt(send, from_h2, writer) => result,
                result = decrypt(receive, reader, to_h2) => result,
            };
            tracing::trace!(?result, "Tailscale control connection ended");
        });
        Ok(near)
    }
}

/// Unlike in the Noise specification, the counter is big-endian.
fn nonce(counter: &mut u64) -> Nonce {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    *counter += 1;
    nonce.into()
}

async fn encrypt(
    key: [u8; 32],
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
) -> Result<()> {
    let cipher = ChaCha20Poly1305::new(&key.into());
    let (mut counter, mut buf) = (0, [0; MAX_DATA]);
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return Ok(to.shutdown().await?);
        }
        let sealed = cipher.encrypt(&nonce(&mut counter), &buf[..n]);
        let sealed = sealed.map_err(|_| anyhow::anyhow!("encryption failed"))?;
        let mut record = vec![RECORD];
        record.extend((sealed.len() as u16).to_be_bytes());
        record.extend(sealed);
        to.write_all(&record).await?;
        to.flush().await?;
    }
}

async fn decrypt(
    key: [u8; 32],
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
) -> Result<()> {
    let cipher = ChaCha20Poly1305::new(&key.into());
    let (mut counter, mut buf) = (0, [0; MAX_RECORD]);
    loop {
        let mut header = [0; 3];
        from.read_exact(&mut header).await?;
        let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
        ensure!(header[0] == RECORD && len <= MAX_RECORD, "invalid record");
        from.read_exact(&mut buf[..len]).await?;
        let data = cipher.decrypt(&nonce(&mut counter), &buf[..len]);
        let data = data.map_err(|_| anyhow::anyhow!("damaged record"))?;
        to.write_all(&data).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The other side of the handshake, as a control server does it.
    async fn serve(key: Private, first: Vec<u8>, mut stream: Stream, version: u16) -> Result<()> {
        let hash: [u8; 32] = Blake2s256::digest(PROTOCOL).into();
        let mut state = Symmetric { hash, chain: hash };
        state.mix_hash(format!("Tailscale Control Protocol v{version}").as_bytes());
        state.mix_hash(&key.public());
        let ephemeral: Public = first[5..37].try_into()?;
        state.mix_hash(&ephemeral);
        let cipher = state.mix_key(key.exchange(&ephemeral));
        let machine: Public = state.decrypt(&cipher, &first[37..85])?.try_into().unwrap();
        let cipher = state.mix_key(key.exchange(&machine));
        state.decrypt(&cipher, &first[85..])?;

        let own = Private::random();
        let mut answer = vec![RESPONSE, 0, 48];
        answer.extend(own.public());
        state.mix_hash(&own.public());
        state.mix_key(own.exchange(&ephemeral));
        let cipher = state.mix_key(own.exchange(&machine));
        answer.extend(state.encrypt(&cipher, &[]));
        stream.write_all(&answer).await?;

        let (receive, send) = state.expand(&[]);
        let (reader, writer) = tokio::io::split(stream);
        let (near, far) = tokio::io::duplex(1024);
        let (from, to) = tokio::io::split(near);
        let (mut echo_from, mut echo_to) = tokio::io::split(far);
        tokio::select! {
            result = encrypt(send, from, writer) => result,
            result = decrypt(receive, reader, to) => result,
            result = async {
                let mut data = vec![0; 100_000];
                echo_from.read_exact(&mut data).await?;
                echo_to.write_all(&data).await?;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                Ok(())
            } => result,
        }
    }

    #[tokio::test]
    async fn exchanges_data_and_notices_the_end() {
        let key = Private::random();
        let (handshake, first) = Handshake::start(Private::random(), &key.public(), 119);
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(serve(key, first, Box::new(server), 119));
        let mut tasks = JoinSet::new();
        let stream = handshake
            .finish(Box::new(client), &mut tasks)
            .await
            .unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let data: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        let copy = data.clone();
        tokio::spawn(async move {
            writer.write_all(&copy).await.unwrap();
            // Keeps this half open.
            std::future::pending::<()>().await;
        });
        let mut back = Vec::new();
        let end = reader.read_to_end(&mut back);
        tokio::time::timeout(std::time::Duration::from_secs(5), end)
            .await
            .unwrap()
            .unwrap();
        assert!(back == data);
    }

    #[tokio::test]
    async fn refuses_a_wrong_server() {
        let (handshake, first) = Handshake::start(Private::random(), &[9; 32], 119);
        let (client, server) = tokio::io::duplex(4096);
        assert!(
            serve(Private::random(), first, Box::new(server), 119)
                .await
                .is_err()
        );
        assert!(
            handshake
                .finish(Box::new(client), &mut JoinSet::new())
                .await
                .is_err()
        );
    }
}
