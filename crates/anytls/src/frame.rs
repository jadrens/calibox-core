use std::collections::BTreeMap;
use std::io;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const HEADER_LEN: usize = 7;
pub const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;

// Protocol v1 commands
pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;

// Protocol v2 commands
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const PROTOCOL_VERSION: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub cmd: u8,
    pub stream_id: u32,
    pub data: Vec<u8>,
}

/// Append one AnyTLS frame header + payload to `dst` (splitting if > `u16::MAX`).
pub fn encode_frame(dst: &mut Vec<u8>, cmd: u8, stream_id: u32, data: &[u8]) {
    if data.is_empty() {
        dst.reserve(HEADER_LEN);
        dst.push(cmd);
        dst.extend_from_slice(&stream_id.to_be_bytes());
        dst.extend_from_slice(&0u16.to_be_bytes());
        return;
    }
    for chunk in data.chunks(MAX_FRAME_PAYLOAD) {
        dst.reserve(HEADER_LEN + chunk.len());
        dst.push(cmd);
        dst.extend_from_slice(&stream_id.to_be_bytes());
        dst.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        dst.extend_from_slice(chunk);
    }
}

/// Read a single AnyTLS frame. Returns `Ok(None)` on clean EOF at a frame boundary.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Frame>> {
    let mut header = [0u8; HEADER_LEN];
    let mut read = 0usize;
    while read < HEADER_LEN {
        let n = reader.read(&mut header[read..]).await?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated anytls frame header",
            ));
        }
        read += n;
    }
    let cmd = header[0];
    let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let data_len = u16::from_be_bytes([header[5], header[6]]) as usize;
    let mut data = vec![0u8; data_len];
    if data_len > 0 {
        reader.read_exact(&mut data).await?;
    }
    Ok(Some(Frame {
        cmd,
        stream_id,
        data,
    }))
}

pub fn sha256_password(password: &str) -> [u8; 32] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn format_settings(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out.into_bytes()
}

pub fn parse_settings(data: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(text) = std::str::from_utf8(data) else {
        return map;
    };
    for line in text.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}
