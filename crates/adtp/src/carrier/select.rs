//! Picks the `ftcp-mode` that works here.

use std::io;

use calibox_transport::ftcp::FtcpMode;

use crate::error::{AdtpError, Result};

/// Opens the first of `modes` that works. All of them look the same on the wire.
pub(super) async fn first_working<T, F: Future<Output = Result<T>>>(
    modes: &[FtcpMode],
    mut open: impl FnMut(FtcpMode) -> F,
) -> Result<T> {
    let mut skipped = Vec::new();
    for &mode in modes {
        match open(mode).await {
            Ok(carrier) => {
                if skipped.is_empty() {
                    tracing::info!(%mode, "opened adtp-ftcp carrier");
                } else {
                    let skipped = skipped.join("; ");
                    tracing::info!(%mode, %skipped, "opened adtp-ftcp carrier");
                }
                return Ok(carrier);
            }
            Err(error) if modes.len() == 1 || is_final(mode, &error) => return Err(error),
            Err(error) => skipped.push(format!("{mode}: {error}")),
        }
    }
    Err(AdtpError::Unsupported(format!(
        "no ftcp-mode works here: {}",
        skipped.join("; ")
    )))
}

/// Whether the settings are wrong or the process ran out of something, which another mode would
/// only hide.
fn is_final(mode: FtcpMode, error: &AdtpError) -> bool {
    match error {
        AdtpError::InvalidConfig(_) => true,
        AdtpError::Io(error) => match error.kind() {
            // The driver takes the UDP port of the same number, which the others do not need.
            io::ErrorKind::AddrInUse => mode != FtcpMode::Driver,
            io::ErrorKind::AddrNotAvailable | io::ErrorKind::OutOfMemory => true,
            _ => is_exhausted(error),
        },
        _ => false,
    }
}

#[cfg(unix)]
fn is_exhausted(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS)
    )
}

#[cfg(not(unix))]
fn is_exhausted(_: &io::Error) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use FtcpMode::*;

    async fn pick(
        modes: &[FtcpMode],
        fail: impl Fn(FtcpMode) -> Option<AdtpError>,
    ) -> (Result<FtcpMode>, Vec<FtcpMode>) {
        let mut tried = Vec::new();
        let picked = first_working(modes, |mode| {
            tried.push(mode);
            std::future::ready(fail(mode).map_or(Ok(mode), Err))
        })
        .await;
        (picked, tried)
    }

    fn io(kind: io::ErrorKind) -> Option<AdtpError> {
        Some(AdtpError::Io(kind.into()))
    }

    #[tokio::test]
    async fn takes_the_first_mode_that_works() {
        let (picked, tried) = pick(&FtcpMode::ALL, |_| None).await;
        assert_eq!((picked.unwrap(), tried), (Raw, vec![Raw]));

        let (picked, tried) = pick(&FtcpMode::ALL, |mode| match mode {
            Raw => io(io::ErrorKind::PermissionDenied),
            Driver => Some(AdtpError::Unsupported("no Ethernet header".into())),
            Tun => None,
        })
        .await;
        assert_eq!((picked.unwrap(), tried), (Tun, vec![Raw, Driver, Tun]));

        let (picked, tried) = pick(&[Tun, Raw], |mode| {
            (mode == Tun).then(|| AdtpError::Unsupported("IPv6".into()))
        })
        .await;
        assert_eq!((picked.unwrap(), tried), (Raw, vec![Tun, Raw]));
    }

    #[tokio::test]
    async fn names_every_mode_if_none_works() {
        let (picked, _) = pick(&FtcpMode::ALL, |mode| {
            Some(AdtpError::Unsupported(format!("reason {mode}")))
        })
        .await;
        let error = picked.unwrap_err().to_string();
        for mode in FtcpMode::ALL {
            assert!(error.contains(&format!("{mode}: ")), "{error}");
            assert!(error.contains(&format!("reason {mode}")), "{error}");
        }

        let (picked, _) = pick(&[Raw], |_| io(io::ErrorKind::PermissionDenied)).await;
        assert!(matches!(picked, Err(AdtpError::Io(_))));
    }

    #[tokio::test]
    async fn reports_wrong_settings_at_once() {
        for error in [
            || io(io::ErrorKind::AddrInUse),
            || io(io::ErrorKind::AddrNotAvailable),
            || Some(AdtpError::InvalidConfig("no such interface".into())),
        ] {
            let (picked, tried) = pick(&FtcpMode::ALL, |_| error()).await;
            assert!(picked.is_err());
            assert_eq!(tried, [Raw]);
        }

        // Somebody else's UDP port is no reason to fail.
        let (picked, _) = pick(&[Driver, Tun], |mode| match mode {
            Driver => io(io::ErrorKind::AddrInUse),
            _ => None,
        })
        .await;
        assert_eq!(picked.unwrap(), Tun);
    }
}
