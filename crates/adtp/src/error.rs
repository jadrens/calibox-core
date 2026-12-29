use crate::crypto::ADTP_VERSION;
use thiserror::Error;

/// Unified error type for `calibox-adtp`.
#[derive(Debug, Error)]
pub enum AdtpError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("wire format error: {0}")]
    Wire(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error(
        "the server speaks ADTP version {0:?} and this end {ADTP_VERSION}; update the older one"
    )]
    VersionNegotiation(Vec<u16>),

    #[error("0-RTT rejected by peer, retry required")]
    RetryRequired,

    #[error("anti-replay check failed: {0}")]
    Replay(String),

    #[error("connection closed: code={code}, reason={reason}")]
    Closed { code: u64, reason: String },

    #[error("stream reset: stream_id={stream_id}, error_code={error_code}")]
    StreamReset { stream_id: u64, error_code: u64 },

    #[error("peer max_streams limit reached")]
    StreamLimit,

    #[error("handshake timed out")]
    HandshakeTimeout,

    #[error("unsupported backend or platform: {0}")]
    Unsupported(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl AdtpError {
    /// The same error for another one who waited for the same thing.
    pub(crate) fn share(&self) -> Self {
        match self {
            Self::HandshakeTimeout => Self::HandshakeTimeout,
            Self::VersionNegotiation(versions) => Self::VersionNegotiation(versions.clone()),
            Self::Io(e) => Self::Io(std::io::Error::new(e.kind(), e.to_string())),
            Self::InvalidConfig(e) => Self::InvalidConfig(e.clone()),
            Self::Unsupported(e) => Self::Unsupported(e.clone()),
            e => Self::Io(std::io::Error::other(e.to_string())),
        }
    }
}

pub type Result<T> = std::result::Result<T, AdtpError>;

impl From<AdtpError> for std::io::Error {
    fn from(err: AdtpError) -> Self {
        match err {
            AdtpError::Io(io) => io,
            AdtpError::Closed { .. } => {
                std::io::Error::new(std::io::ErrorKind::ConnectionReset, err)
            }
            AdtpError::StreamReset { .. } => {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, err)
            }
            AdtpError::HandshakeTimeout => std::io::Error::new(std::io::ErrorKind::TimedOut, err),
            AdtpError::Unsupported(_) => std::io::Error::new(std::io::ErrorKind::Unsupported, err),
            other => std::io::Error::other(other),
        }
    }
}
