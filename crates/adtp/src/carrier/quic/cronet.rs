//! Openings written by Chromium's own network stack.
//!
//! libcronet cannot be loaded into a statically linked core, so a helper program does it. The
//! helper lets libcronet connect to a socket on the loopback interface and prints the datagrams
//! that arrive there. It gets the server name and nothing else. We open the Initial packets, whose
//! keys are public, and change only the connection ID and the ML-KEM key.

use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::crypto_stream::CryptoStream;
use super::packet::{
    Frame, INITIAL, InitialKeys, crypto_frame, frames, initial_overhead, parse_long,
};
use super::{CID, MAX_INITIALS, tls};
use crate::error::{AdtpError, Result};

const HELPER: &str = if cfg!(windows) {
    "calibox-cronet-helper.exe"
} else {
    "calibox-cronet-helper"
};
const LIBRARY: &str = if cfg!(windows) {
    "libcronet.dll"
} else if cfg!(target_os = "macos") {
    "libcronet.dylib"
} else {
    "libcronet.so"
};
/// `CREATE_NO_WINDOW` of the Windows API.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// A QUIC endpoint must be able to receive this much (RFC 9000 §14.1), and an Initial from a
/// client is at least as long.
const MIN_DATAGRAM: usize = 1200;
/// An Ethernet frame holds no more.
const MAX_DATAGRAM: usize = 1500;
/// More than any ClientHello of a browser needs.
const MAX_DATAGRAMS: usize = 8;

enum Piece {
    Padding(usize),
    Ping,
    Crypto(Range<usize>),
}

/// An Initial packet without its CRYPTO data.
pub(super) struct Packet {
    pub(super) number: u8,
    pub(super) number_len: usize,
    pieces: Vec<Piece>,
}

impl Packet {
    /// The packet's frames, with the CRYPTO data out of `hello`.
    pub(super) fn frames(&self, hello: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for piece in &self.pieces {
            match piece {
                Piece::Padding(len) => out.resize(out.len() + len, 0),
                Piece::Ping => out.push(1),
                Piece::Crypto(range) => crypto_frame(&mut out, range.start, &hello[range.clone()]),
            }
        }
        out
    }
}

/// The first flight of a connection that libcronet opened.
pub(super) struct Sample {
    pub(super) hello: Vec<u8>,
    pub(super) packets: Vec<Packet>,
}

impl Sample {
    /// Read datagrams until the ClientHello is complete.
    fn read(datagrams: &[Vec<u8>]) -> std::result::Result<Option<Self>, &'static str> {
        let mut stream = CryptoStream::default();
        let mut packets = Vec::new();
        let mut payloads = Vec::new();
        for datagram in datagrams {
            let long = parse_long(datagram).ok_or("not a QUIC v1 packet")?;
            // Our connection ID takes the place of the original, and the server expects no more
            // than that in the header.
            if long.ty != INITIAL
                || long.dcid.len() != CID
                || long.body.end != datagram.len()
                || datagram.len() - long.body.len() != initial_overhead(CID, 0) - 1 - 16
            {
                return Err("an Initial packet of an unknown form");
            }
            let (number, payload) = InitialKeys::client(&datagram[long.dcid.clone()])
                .open(datagram, long.body.clone())
                .ok_or("an Initial packet that does not open")?;
            let mut pieces = Vec::new();
            for frame in frames(&payload) {
                pieces.push(match frame {
                    Some(Frame::Padding(len)) => Piece::Padding(len),
                    Some(Frame::Ping) => Piece::Ping,
                    Some(Frame::Crypto(offset, data)) => Piece::Crypto(offset..offset + data.len()),
                    _ => return Err("an unexpected frame"),
                });
            }
            stream.add(&payload).ok_or("a ClientHello out of bounds")?;
            packets.push(Packet {
                number: u8::try_from(number)
                    .ok()
                    .filter(|&n| n < MAX_INITIALS)
                    .ok_or("a large packet number")?,
                number_len: long.body.len() - 16 - payload.len(),
                pieces,
            });
            payloads.push(payload);
        }
        let Some(hello) = stream.message() else {
            return Ok(None);
        };
        let whole = |packet: &Packet| {
            packet
                .pieces
                .iter()
                .all(|p| !matches!(p, Piece::Crypto(range) if range.end > hello.len()))
        };
        // Whatever we cannot write exactly as it was would be a trace of our own.
        let same = packets.iter().all(whole)
            && packets
                .iter()
                .zip(&payloads)
                .all(|(packet, payload)| packet.frames(&hello) == *payload);
        if !same {
            return Err("frames that we would write in another way");
        }
        Ok(Some(Self { hello, packets }))
    }
}

/// Where the helper and libcronet are.
#[derive(Clone)]
pub(super) struct Cronet {
    helper: PathBuf,
    library: PathBuf,
}

impl Cronet {
    /// Both have to be next to the program of the core. There is no option for the place: a
    /// subscription could use it to run any program.
    pub(super) fn installed() -> Result<Self> {
        let program = std::env::current_exe()?;
        Self::in_dir(program.parent().unwrap_or(Path::new("")))
    }

    pub(super) fn in_dir(dir: &Path) -> Result<Self> {
        let (helper, library) = (dir.join(HELPER), dir.join(LIBRARY));
        for file in [&helper, &library] {
            if !file.is_file() {
                return Err(AdtpError::Unsupported(format!(
                    "fingerprint: cronet needs {}",
                    file.display()
                )));
            }
        }
        Ok(Self { helper, library })
    }

    /// Let libcronet open a connection to `sni`, which never leaves this computer.
    async fn sample(&self, sni: &str, limit: Duration) -> Result<Sample> {
        let mut command = Command::new(&self.helper);
        // Otherwise a core without a console would show a window.
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        let mut child = command
            .arg(&self.library)
            .arg(sni)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| failed(format!("cannot start {}: {e}", self.helper.display())))?;
        let mut out = child.stdout.take().expect("stdout is piped");
        let read = async {
            let mut datagrams = Vec::new();
            while datagrams.len() < MAX_DATAGRAMS {
                let Ok(len) = out.read_u16().await else {
                    return Err(None);
                };
                let len = usize::from(len);
                if !(MIN_DATAGRAM..=MAX_DATAGRAM).contains(&len) {
                    return Err(Some("a datagram of an unusual size"));
                }
                let mut datagram = vec![0; len];
                if out.read_exact(&mut datagram).await.is_err() {
                    return Err(None);
                }
                datagrams.push(datagram);
                if let Some(sample) = Sample::read(&datagrams).map_err(Some)? {
                    return Ok(sample);
                }
            }
            Err(Some("no complete ClientHello"))
        };
        let sample = match tokio::time::timeout(limit, read).await {
            Ok(Ok(sample)) => sample,
            Ok(Err(Some(problem))) => return Err(failed(format!("libcronet sent {problem}"))),
            Err(_) => return Err(failed("libcronet did not connect in time".into())),
            // The helper ended early and says why.
            Ok(Err(None)) => {
                let mut reason = String::new();
                if let Some(err) = child.stderr.take() {
                    let _ = tokio::time::timeout(limit, err.take(1024).read_to_string(&mut reason))
                        .await;
                }
                return Err(failed(format!("the helper stopped: {}", reason.trim())));
            }
        };
        match tls::read_client_hello(&sample.hello) {
            Some((name, _)) if name.eq_ignore_ascii_case(sni) => Ok(sample),
            Some(_) => Err(failed("libcronet used another server name".into())),
            None => Err(failed("libcronet sent no X25519MLKEM768 key".into())),
        }
    }
}

fn failed(reason: String) -> AdtpError {
    AdtpError::Unsupported(format!("fingerprint: cronet: {reason}"))
}

/// Supplies every opening of a path with a sample of its own.
pub(super) struct Samples {
    cronet: Cronet,
    sni: String,
    limit: Duration,
    next: Mutex<Next>,
}

enum Next {
    Ready(Sample),
    Coming,
    None,
}

impl Samples {
    /// Returns with the first sample at hand.
    pub(super) async fn new(cronet: Cronet, sni: &str, limit: Duration) -> Result<Arc<Self>> {
        let first = cronet.sample(sni, limit).await?;
        Ok(Arc::new(Self {
            cronet,
            sni: sni.to_owned(),
            limit,
            next: Mutex::new(Next::Ready(first)),
        }))
    }

    /// Whether [`Self::take`] has a sample. If not, one is on its way: most paths open once, so
    /// there is no stock.
    pub(super) fn ready(self: &Arc<Self>) -> bool {
        let mut next = self.next.lock().unwrap();
        match *next {
            Next::Ready(_) => return true,
            Next::Coming => return false,
            Next::None => *next = Next::Coming,
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let sample = this.cronet.sample(&this.sni, this.limit).await;
            *this.next.lock().unwrap() = match sample {
                Ok(sample) => Next::Ready(sample),
                Err(error) => {
                    tracing::warn!(%error, "adtp-udp-quic cannot open a new connection");
                    Next::None
                }
            };
        });
        false
    }

    pub(super) fn take(&self) -> Option<Sample> {
        match std::mem::replace(&mut *self.next.lock().unwrap(), Next::None) {
            Next::Ready(sample) => Some(sample),
            Next::Coming | Next::None => None,
        }
    }
}

#[cfg(test)]
mod tests;
