//! Per-account accounting on the outbound side of a relay.
//! Writes/sends are uploads, reads/receives are downloads.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use calibox_transport::udp::{Association, Datagram};
use calibox_transport::{Flow, Handler, Stream};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, futures::OwnedNotified};

pub struct AccountUnlimitedOps {
    pub enter: fn(&Arc<Account>) -> Option<UnlimitedGuard>,
    pub upload: fn(&Account, usize),
    pub download: fn(&Account, usize),
    pub wrap_tcp: fn(&Arc<Account>, Stream) -> Stream,
    pub wrap_udp: fn(&Arc<Account>, Association) -> Association,
}

fn enter_unlimited_enabled(acc: &Arc<Account>) -> Option<UnlimitedGuard> {
    if acc.is_unlimited() {
        Some(acc.enter_unlimited())
    } else {
        None
    }
}

fn enter_unlimited_noop(_acc: &Arc<Account>) -> Option<UnlimitedGuard> {
    None
}

fn record_upload_enabled(acc: &Account, bytes: usize) {
    if let Usage::Unlimited { upload, .. } = &acc.usage {
        upload.fetch_add(bytes as u64, Relaxed);
    }
}

fn record_download_enabled(acc: &Account, bytes: usize) {
    if let Usage::Unlimited { download, .. } = &acc.usage {
        download.fetch_add(bytes as u64, Relaxed);
    }
}

fn record_noop(_acc: &Account, _bytes: usize) {}

fn wrap_tcp_enabled(acc: &Arc<Account>, inner: Stream) -> Stream {
    if acc.is_unlimited() {
        Box::new(UnlimitedStream {
            guard: acc.enter_unlimited(),
            inner,
        })
    } else {
        Box::new(MeteredStream {
            session: acc.session(inner),
            read_wait: None,
            write_wait: None,
        })
    }
}

fn wrap_tcp_disabled(acc: &Arc<Account>, inner: Stream) -> Stream {
    if acc.is_unlimited() {
        inner
    } else {
        Box::new(MeteredStream {
            session: acc.session(inner),
            read_wait: None,
            write_wait: None,
        })
    }
}

fn wrap_udp_enabled(acc: &Arc<Account>, inner: Association) -> Association {
    if acc.is_unlimited() {
        Box::new(UnlimitedDatagram {
            guard: acc.enter_unlimited(),
            inner,
        })
    } else {
        Box::new(acc.session(inner))
    }
}

fn wrap_udp_disabled(acc: &Arc<Account>, inner: Association) -> Association {
    if acc.is_unlimited() {
        inner
    } else {
        Box::new(acc.session(inner))
    }
}

static ACCOUNT_UNLIMITED_ENABLED: AccountUnlimitedOps = AccountUnlimitedOps {
    enter: enter_unlimited_enabled,
    upload: record_upload_enabled,
    download: record_download_enabled,
    wrap_tcp: wrap_tcp_enabled,
    wrap_udp: wrap_udp_enabled,
};

static ACCOUNT_UNLIMITED_DISABLED: AccountUnlimitedOps = AccountUnlimitedOps {
    enter: enter_unlimited_noop,
    upload: record_noop,
    download: record_noop,
    wrap_tcp: wrap_tcp_disabled,
    wrap_udp: wrap_udp_disabled,
};

fn unlimited_ops_ptr(enabled: bool) -> *mut AccountUnlimitedOps {
    if enabled {
        (&ACCOUNT_UNLIMITED_ENABLED as *const AccountUnlimitedOps).cast_mut()
    } else {
        (&ACCOUNT_UNLIMITED_DISABLED as *const AccountUnlimitedOps).cast_mut()
    }
}

pub struct Account {
    name: String,
    id: Option<String>,
    active: AtomicU64,
    usage: Usage,
    unlimited_ops: AtomicPtr<AccountUnlimitedOps>,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
struct MeteredOutbound {
    account: Arc<Account>,
    inner: Arc<dyn Handler>,
}

#[async_trait::async_trait]
impl Handler for MeteredOutbound {
    async fn connect(&self, flow: Flow) -> anyhow::Result<Stream> {
        Ok(self.account.stream(self.inner.connect(flow).await?))
    }
}

enum Usage {
    Unlimited {
        upload: AtomicU64,
        download: AtomicU64,
    },
    Limited {
        limit: u64,
        state: Mutex<State>,
        changed: Arc<Notify>,
    },
}

#[derive(Default)]
struct State {
    upload: u64,
    download: u64,
    reserved: u64,
    waiting: bool,
}

#[derive(Clone, Copy)]
enum Direction {
    Upload,
    Download,
}

fn exhausted() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "traffic quota exceeded")
}

impl Account {
    pub fn new(name: String, id: Option<String>, limit: Option<u64>) -> Self {
        let usage = match limit {
            None => Usage::Unlimited {
                upload: AtomicU64::new(0),
                download: AtomicU64::new(0),
            },
            Some(limit) => Usage::Limited {
                limit,
                state: Mutex::default(),
                changed: Arc::new(Notify::new()),
            },
        };
        Self {
            name,
            id,
            active: AtomicU64::new(0),
            usage,
            unlimited_ops: AtomicPtr::new(unlimited_ops_ptr(true)),
        }
    }

    #[inline(always)]
    pub fn unlimited_ops(&self) -> &'static AccountUnlimitedOps {
        // SAFETY: `unlimited_ops` only ever points to `'static` vtables.
        unsafe { &*self.unlimited_ops.load(Relaxed) }
    }

    pub fn set_unlimited_enabled(&self, enabled: bool) {
        self.unlimited_ops
            .store(unlimited_ops_ptr(enabled), Relaxed);
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    pub fn active_sessions(&self) -> u64 {
        self.active.load(Relaxed)
    }

    pub fn usage_pair(&self) -> (u64, u64) {
        match &self.usage {
            Usage::Unlimited { upload, download } => (upload.load(Relaxed), download.load(Relaxed)),
            Usage::Limited { state, .. } => {
                let state = state.lock().unwrap();
                (state.upload, state.download)
            }
        }
    }

    pub fn restore_usage(&self, up: u64, down: u64) {
        match &self.usage {
            Usage::Unlimited { upload, download } => {
                upload.fetch_add(up, Relaxed);
                download.fetch_add(down, Relaxed);
            }
            Usage::Limited { limit, state, .. } => {
                let mut state = state.lock().unwrap();
                let avail_for_up = limit
                    .saturating_sub(state.upload)
                    .saturating_sub(state.download)
                    .saturating_sub(state.reserved);
                let add_up = up.min(avail_for_up);
                state.upload += add_up;
                let avail_for_down = limit
                    .saturating_sub(state.upload)
                    .saturating_sub(state.download)
                    .saturating_sub(state.reserved);
                let add_down = down.min(avail_for_down);
                state.download += add_down;
            }
        }
    }

    pub fn reset_unlimited_usage(&self) {
        if let Usage::Unlimited { upload, download } = &self.usage {
            upload.store(0, Relaxed);
            download.store(0, Relaxed);
        }
    }

    /// Check committed usage before opening a new session.
    pub fn check(&self) -> io::Result<()> {
        if let Usage::Limited { limit, state, .. } = &self.usage {
            let state = state.lock().unwrap();
            if state.upload + state.download >= *limit {
                return Err(exhausted());
            }
        }
        Ok(())
    }

    pub fn matches(&self, user: &calibox_config::User) -> bool {
        let limit = match self.usage {
            Usage::Unlimited { .. } => None,
            Usage::Limited { limit, .. } => Some(limit),
        };
        self.id == user.id && limit == user.traffic_limit
    }
    pub fn snapshot(&self) -> Value {
        let (upload, download, limit) = match &self.usage {
            Usage::Unlimited { upload, download } => {
                (upload.load(Relaxed), download.load(Relaxed), None)
            }
            Usage::Limited { limit, state, .. } => {
                let state = state.lock().unwrap();
                (state.upload, state.download, Some(*limit))
            }
        };
        json!({
            "name": self.name,
            "id": self.id,
            "upload": upload,
            "download": download,
            "limit": limit,
            "remaining": limit.map(|n| n.saturating_sub(upload.saturating_add(download))),
            "active": self.active.load(Relaxed),
        })
    }

    pub fn is_unlimited(&self) -> bool {
        matches!(self.usage, Usage::Unlimited { .. })
    }

    pub fn enter_unlimited(self: &Arc<Self>) -> UnlimitedGuard {
        self.active.fetch_add(1, Relaxed);
        UnlimitedGuard {
            account: self.clone(),
        }
    }

    #[inline(always)]
    pub fn enter_unlimited_opt(self: &Arc<Self>) -> Option<UnlimitedGuard> {
        (self.unlimited_ops().enter)(self)
    }

    #[inline(always)]
    pub fn record_unlimited_upload(&self, bytes: usize) {
        (self.unlimited_ops().upload)(self, bytes);
    }

    #[inline(always)]
    pub fn record_unlimited_download(&self, bytes: usize) {
        (self.unlimited_ops().download)(self, bytes);
    }

    pub fn stream(self: &Arc<Self>, inner: Stream) -> Stream {
        (self.unlimited_ops().wrap_tcp)(self, inner)
    }

    pub fn datagram(self: &Arc<Self>, inner: Association) -> Association {
        (self.unlimited_ops().wrap_udp)(self, inner)
    }

    /// An outbound whose TCP connections count. Its shortcuts in the kernel are not forwarded, so
    /// a quota sees all data.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub fn outbound(self: &Arc<Self>, inner: Arc<dyn Handler>) -> Arc<dyn Handler> {
        Arc::new(MeteredOutbound {
            account: self.clone(),
            inner,
        })
    }

    fn session<T>(self: &Arc<Self>, inner: T) -> Session<T> {
        self.active.fetch_add(1, Relaxed);
        Session {
            account: self.clone(),
            inner,
        }
    }

    // A reservation covers one stream poll or one whole packet. Never hold
    // the mutex while calling the transport, polling a future or waking tasks.
    fn poll_reserve(
        &self,
        cx: &mut Context<'_>,
        wait: &mut Waiter,
        direction: Direction,
        requested: usize,
        minimum: usize,
    ) -> Poll<io::Result<Reservation<'_>>> {
        let mut len = requested;
        if let Usage::Limited {
            limit,
            state,
            changed,
        } = &self.usage
        {
            loop {
                if let Some(notification) = wait {
                    ready!(notification.as_mut().poll(cx));
                    *wait = None;
                }
                let mut state = state.lock().unwrap();
                let remaining = limit - state.upload - state.download;
                if remaining == 0 || remaining < minimum as u64 {
                    return Poll::Ready(Err(exhausted()));
                }
                let available = remaining - state.reserved;
                if available >= minimum as u64 {
                    len = available.min(requested as u64) as usize;
                    state.reserved += len as u64;
                    break;
                }
                // An in-flight operation may refund bytes. Subscribe and enable under
                // the lock so completion before the first poll cannot be lost.
                state.waiting = true;
                let mut fut = Box::pin(changed.clone().notified_owned());
                fut.as_mut().enable();
                *wait = Some(fut);
            }
        }
        Poll::Ready(Ok(Reservation {
            usage: &self.usage,
            direction,
            len,
            transferred: 0,
        }))
    }

    async fn reserve_packet(
        &self,
        direction: Direction,
        len: usize,
    ) -> io::Result<Reservation<'_>> {
        let mut wait = None;
        poll_fn(|cx| self.poll_reserve(cx, &mut wait, direction, len, len)).await
    }
}

type Waiter = Option<Pin<Box<OwnedNotified>>>;

struct Reservation<'a> {
    usage: &'a Usage,
    direction: Direction,
    len: usize,
    transferred: usize,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        // Pending stream polls, errors and cancellation leave transferred at zero.
        let bytes = self.transferred as u64;
        match self.usage {
            Usage::Unlimited { upload, download } => {
                if bytes != 0 {
                    let counter = match self.direction {
                        Direction::Upload => upload,
                        Direction::Download => download,
                    };
                    counter.fetch_add(bytes, Relaxed);
                }
            }
            Usage::Limited { state, changed, .. } => {
                let mut state = state.lock().unwrap();
                state.reserved -= self.len as u64;
                match self.direction {
                    Direction::Upload => state.upload += bytes,
                    Direction::Download => state.download += bytes,
                }
                if std::mem::take(&mut state.waiting) {
                    drop(state);
                    changed.notify_waiters();
                }
            }
        }
    }
}

pub struct UnlimitedGuard {
    account: Arc<Account>,
}

impl UnlimitedGuard {
    pub fn upload(&self, bytes: usize) {
        self.account.record_unlimited_upload(bytes);
    }

    pub fn download(&self, bytes: usize) {
        self.account.record_unlimited_download(bytes);
    }
}

impl Drop for UnlimitedGuard {
    fn drop(&mut self) {
        self.account.active.fetch_sub(1, Relaxed);
    }
}

struct Session<T> {
    account: Arc<Account>,
    inner: T,
}

impl<T> Drop for Session<T> {
    fn drop(&mut self) {
        self.account.active.fetch_sub(1, Relaxed);
    }
}

struct MeteredStream {
    session: Session<Stream>,
    read_wait: Waiter,
    write_wait: Waiter,
}

impl AsyncRead for MeteredStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut reservation = ready!(this.session.account.poll_reserve(
            cx,
            &mut this.read_wait,
            Direction::Download,
            buf.remaining(),
            1,
        ))?;
        let inner = Pin::new(&mut this.session.inner);
        if reservation.len == buf.remaining() {
            let before = buf.filled().len();
            ready!(inner.poll_read(cx, buf))?;
            reservation.transferred = buf.filled().len() - before;
        } else {
            // Initialize the bounded slice in the parent before advancing it.
            let mut bounded = ReadBuf::new(buf.initialize_unfilled_to(reservation.len));
            ready!(inner.poll_read(cx, &mut bounded))?;
            reservation.transferred = bounded.filled().len();
            buf.advance(reservation.transferred);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MeteredStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let mut reservation = ready!(this.session.account.poll_reserve(
            cx,
            &mut this.write_wait,
            Direction::Upload,
            buf.len(),
            1,
        ))?;
        let inner = Pin::new(&mut this.session.inner);
        let written = ready!(inner.poll_write(cx, &buf[..reservation.len]))?;
        reservation.transferred = written;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.session.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.session.inner).poll_shutdown(cx)
    }
}

#[async_trait::async_trait]
impl Datagram for Session<Association> {
    fn reply_peer(&self) -> Option<std::net::SocketAddr> {
        self.inner.reply_peer()
    }

    async fn send(&mut self, data: Vec<u8>) -> anyhow::Result<()> {
        let mut reservation = self
            .account
            .reserve_packet(Direction::Upload, data.len())
            .await?;
        self.inner.send(data).await?;
        reservation.transferred = reservation.len;
        Ok(())
    }

    async fn recv(&mut self) -> anyhow::Result<Vec<u8>> {
        self.account.check()?;
        let data = self.inner.recv().await?;
        let mut reservation = self
            .account
            .reserve_packet(Direction::Download, data.len())
            .await?;
        reservation.transferred = data.len();
        Ok(data)
    }
}

struct UnlimitedStream {
    guard: UnlimitedGuard,
    inner: Stream,
}

impl AsyncRead for UnlimitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let old = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        let added = buf.filled().len() - old;
        if added > 0 {
            self.guard.download(added);
        }
        res
    }
}

impl AsyncWrite for UnlimitedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.guard.upload(n);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct UnlimitedDatagram {
    guard: UnlimitedGuard,
    inner: Association,
}

#[async_trait::async_trait]
impl Datagram for UnlimitedDatagram {
    fn reply_peer(&self) -> Option<std::net::SocketAddr> {
        self.inner.reply_peer()
    }

    async fn send(&mut self, data: Vec<u8>) -> anyhow::Result<()> {
        let len = data.len();
        self.inner.send(data).await?;
        self.guard.upload(len);
        Ok(())
    }

    async fn recv(&mut self) -> anyhow::Result<Vec<u8>> {
        let data = self.inner.recv().await?;
        self.guard.download(data.len());
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, ErrorKind::PermissionDenied};
    use std::mem::MaybeUninit;
    use std::task::Waker;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::sync::{Barrier, mpsc};
    use tokio::time::timeout;

    fn limited(limit: u64) -> Arc<Account> {
        Arc::new(Account::new("test".into(), Some("1".into()), Some(limit)))
    }

    #[tokio::test]
    async fn exact_limit_across_sessions_and_prefilled_uninit_read() {
        let account = limited(5);
        let mut writer = account.stream(Box::new(tokio::io::empty()));
        let mut reader = account.stream(Box::new(Cursor::new(b"abcd".to_vec())));
        writer.write_all(b"12").await.unwrap();

        let mut storage = [MaybeUninit::uninit(); 12];
        let mut buf = ReadBuf::uninit(&mut storage);
        buf.put_slice(b"x");
        poll_fn(|cx| Pin::new(&mut reader).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"xabc");
        assert_eq!(
            account.snapshot(),
            json!({
                "name": "test", "id": "1", "upload": 2, "download": 3,
                "limit": 5, "remaining": 0, "active": 2,
            })
        );
        assert_eq!(account.check().unwrap_err().kind(), PermissionDenied);
        assert_eq!(
            writer.write(b"x").await.unwrap_err().kind(),
            PermissionDenied
        );
        assert_eq!(
            reader.read(&mut [0]).await.unwrap_err().kind(),
            PermissionDenied
        );
        writer.flush().await.unwrap();
        writer.shutdown().await.unwrap();
        drop((writer, reader));
        assert_eq!(account.snapshot()["active"], 0);
    }

    #[tokio::test]
    async fn short_write_pending_error_and_eof_refund() {
        let account = limited(7);
        let (inner, peer) = duplex(2);
        let mut stream = account.stream(Box::new(inner));
        assert_eq!(stream.write(b"1234567").await.unwrap(), 2);
        let mut cx = Context::from_waker(Waker::noop());
        let mut storage = [0; 5];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, b"12345")
                .is_pending()
        );
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );
        drop(peer);
        assert!(stream.write(b"12345").await.is_err());
        assert_eq!(stream.read(&mut [0; 5]).await.unwrap(), 0);
        assert_eq!(account.snapshot()["remaining"], 5);
        let mut other = account.stream(Box::new(tokio::io::empty()));
        assert_eq!(other.write(b"123456").await.unwrap(), 5);
        assert_eq!(account.snapshot()["upload"], 7);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_reads_and_writes_share_one_budget() {
        let account = limited(137);
        let start = Arc::new(Barrier::new(16));
        let mut jobs = tokio::task::JoinSet::new();
        for index in 0..16 {
            let mut stream = account.stream(Box::new(Cursor::new(vec![0; 13])));
            let start = start.clone();
            jobs.spawn(async move {
                start.wait().await;
                let upload = index % 2 == 0;
                let result = if upload {
                    stream.write(&[0; 13]).await
                } else {
                    stream.read(&mut [0; 13]).await
                };
                match result {
                    Ok(n) => (upload, n),
                    Err(e) => {
                        assert_eq!(e.kind(), PermissionDenied);
                        (upload, 0)
                    }
                }
            });
        }
        let (mut upload, mut download) = (0, 0);
        while let Some(job) = jobs.join_next().await {
            match job.unwrap() {
                (true, n) => upload += n,
                (false, n) => download += n,
            }
        }
        assert_eq!(upload + download, 137);
        let stats = account.snapshot();
        assert_eq!(stats["upload"], upload);
        assert_eq!(stats["download"], download);
        assert_eq!(stats["active"], 0);
    }

    struct Packets {
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl Datagram for Packets {
        async fn send(&mut self, data: Vec<u8>) -> anyhow::Result<()> {
            self.tx
                .send(data)
                .await
                .map_err(|_| anyhow::anyhow!("closed"))
        }

        async fn recv(&mut self) -> anyhow::Result<Vec<u8>> {
            self.rx
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("closed"))
        }
    }

    fn packets(
        account: &Arc<Account>,
    ) -> (Association, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (tx, outgoing) = mpsc::channel(1);
        let (incoming, rx) = mpsc::channel(1);
        (
            account.datagram(Box::new(Packets { tx, rx })),
            incoming,
            outgoing,
        )
    }

    #[tokio::test]
    async fn udp_accepts_or_rejects_whole_packets_only() {
        let account = limited(5);
        let (mut socket, incoming, mut outgoing) = packets(&account);
        assert!(socket.send(vec![0; 6]).await.is_err());
        assert!(outgoing.try_recv().is_err());
        socket.send(vec![1; 2]).await.unwrap();
        assert_eq!(outgoing.recv().await.unwrap(), [1; 2]);
        incoming.send(vec![2; 4]).await.unwrap();
        assert!(socket.recv().await.is_err());
        assert_eq!(account.snapshot()["remaining"], 3);
        incoming.send(vec![3; 3]).await.unwrap();
        assert_eq!(socket.recv().await.unwrap(), [3; 3]);
        assert!(socket.send(vec![1]).await.is_err());
        assert!(socket.recv().await.is_err());
        assert_eq!(account.snapshot()["download"], 3);
        assert_eq!(account.snapshot()["upload"], 2);
    }

    #[tokio::test]
    async fn cancelled_udp_send_releases_quota_to_stream_and_errors_are_free() {
        let account = limited(6);
        let (mut socket, incoming, outgoing) = packets(&account);
        socket.send(vec![0]).await.unwrap(); // Fill the transport queue.
        let mut send = socket.send(vec![1; 5]);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        let mut stream = account.stream(Box::new(tokio::io::empty()));
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, b"12345")
                .is_pending()
        );
        assert_eq!(account.snapshot()["remaining"], 5);
        drop(send);
        drop((incoming, outgoing));
        assert!(socket.send(vec![2; 5]).await.is_err());
        assert!(socket.recv().await.is_err());
        timeout(Duration::from_secs(2), stream.write_all(b"12345"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(account.snapshot()["upload"], 6);
        assert_eq!(account.snapshot()["active"], 2);
        drop(socket);
        assert_eq!(account.snapshot()["active"], 1);
    }

    #[tokio::test]
    async fn quota_waiter_wakes_even_when_notified_before_first_poll() {
        let account = limited(4);
        let mut wait = None;
        // Hold a 4-byte reservation so a concurrent write must subscribe to `changed`.
        let res = match poll_fn(|cx| {
            Poll::Ready(account.poll_reserve(cx, &mut wait, Direction::Upload, 4, 4))
        })
        .await
        {
            Poll::Ready(Ok(res)) => res,
            _ => unreachable!(),
        };
        let mut cx = Context::from_waker(Waker::noop());
        let mut second_wait = None;
        assert!(
            account
                .poll_reserve(&mut cx, &mut second_wait, Direction::Upload, 1, 1)
                .is_pending()
        );
        // Simulate refund happening before `second_wait` is polled at all.
        drop(res);
        // Next poll on `second_wait` inside `poll_reserve` must resolve immediately without hanging.
        assert!(
            account
                .poll_reserve(&mut cx, &mut second_wait, Direction::Upload, 1, 1)
                .is_ready()
        );
    }

    #[tokio::test]
    async fn zero_limit_and_unlimited_are_distinct() {
        let zero = limited(0);
        assert_eq!(zero.check().unwrap_err().kind(), PermissionDenied);
        let mut blocked = zero.stream(Box::new(tokio::io::empty()));
        assert_eq!(
            blocked.write(b"x").await.unwrap_err().kind(),
            PermissionDenied
        );

        let account = Arc::new(Account::new("free".into(), None, None));
        let mut stream = account.stream(Box::new(Cursor::new(b"abc".to_vec())));
        assert_eq!(stream.read(&mut [0; 10]).await.unwrap(), 3);
        stream.write_all(b"xy").await.unwrap();
        let (mut socket, _, _outgoing) = packets(&account);
        socket.send(vec![0; 10]).await.unwrap();
        assert_eq!(
            account.snapshot(),
            json!({
                "name": "free", "id": null, "upload": 12, "download": 3,
                "limit": null, "remaining": null, "active": 2,
            })
        );
        account.check().unwrap();
    }

    #[tokio::test]
    async fn unlimited_function_pointers_bypass_wrapping_when_disabled() {
        let unlimited = Arc::new(Account::new("free".into(), None, None));
        unlimited.set_unlimited_enabled(false);
        assert!(unlimited.enter_unlimited_opt().is_none());
        let (duplex_a, _duplex_b) = duplex(64);
        let raw_stream = unlimited.stream(Box::new(duplex_a));
        assert!((raw_stream.as_ref() as &dyn std::any::Any).is::<tokio::io::DuplexStream>());
        assert_eq!(unlimited.active_sessions(), 0);

        let quota = limited(4);
        quota.set_unlimited_enabled(false);
        let mut metered = quota.stream(Box::new(tokio::io::empty()));
        metered.write_all(b"1234").await.unwrap();
        assert_eq!(
            metered.write(b"5").await.unwrap_err().kind(),
            PermissionDenied
        );
    }
}
