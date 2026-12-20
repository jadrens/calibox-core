use std::fmt;
use std::future::pending;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

const COMMAND_CHANNEL_CAPACITY: usize = 16;

#[derive(Default)]
pub(crate) struct GenerationTasks {
    legacy_critical: JoinSet<Result<()>>,
    critical: JoinSet<(&'static str, Result<()>)>,
    auxiliary: JoinSet<(&'static str, Result<()>)>,
}

impl GenerationTasks {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn spawn_critical<F>(&mut self, name: &'static str, fut: F)
    where
        F: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        self.critical.spawn(async move { (name, fut.await) });
    }

    pub(crate) fn spawn_auxiliary<F>(&mut self, name: &'static str, fut: F)
    where
        F: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        self.auxiliary.spawn(async move { (name, fut.await) });
    }

    fn adopt_legacy_critical(&mut self, legacy: JoinSet<Result<()>>) {
        self.legacy_critical = legacy;
    }

    fn is_empty(&self) -> bool {
        self.critical.is_empty() && self.legacy_critical.is_empty() && self.auxiliary.is_empty()
    }

    async fn join_next_event(
        &mut self,
    ) -> Option<(
        bool,
        &'static str,
        std::result::Result<Result<()>, tokio::task::JoinError>,
    )> {
        let critical = &mut self.critical;
        let legacy_critical = &mut self.legacy_critical;
        let auxiliary = &mut self.auxiliary;
        tokio::select! {
            biased;
            Some(res) = critical.join_next(), if !critical.is_empty() => {
                match res {
                    Ok((name, inner)) => Some((true, name, Ok(inner))),
                    Err(join_err) => Some((true, "critical", Err(join_err))),
                }
            }
            Some(res) = legacy_critical.join_next(), if !legacy_critical.is_empty() => {
                Some((true, "critical", res))
            }
            Some(res) = auxiliary.join_next(), if !auxiliary.is_empty() => {
                match res {
                    Ok((name, inner)) => Some((false, name, Ok(inner))),
                    Err(join_err) => Some((false, "auxiliary", Err(join_err))),
                }
            }
            else => None,
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        self.critical.abort_all();
        self.legacy_critical.abort_all();
        self.auxiliary.abort_all();
        while self.critical.join_next().await.is_some() {}
        while self.legacy_critical.join_next().await.is_some() {}
        while self.auxiliary.join_next().await.is_some() {}
    }
}

#[async_trait::async_trait]
pub(crate) trait Generation: Send + Sync + 'static {
    async fn start(&self, tasks: &mut JoinSet<Result<()>>) -> Result<()> {
        let _ = tasks;
        Ok(())
    }
    async fn start_classified(&self, tasks: &mut GenerationTasks) -> Result<()> {
        let mut legacy = JoinSet::new();
        let res = self.start(&mut legacy).await;
        tasks.adopt_legacy_critical(legacy);
        res
    }
    fn publish(&self);
    fn prepare_shutdown(&self) {}
    fn retire(&self) {}
}

struct ReplaceCommand {
    next: Arc<dyn Generation>,
    reply: oneshot::Sender<Result<()>>,
}

#[derive(Clone)]
pub(crate) struct Handle {
    tx: mpsc::Sender<ReplaceCommand>,
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handle").finish_non_exhaustive()
    }
}

impl Handle {
    pub(crate) async fn replace(&self, next: Arc<dyn Generation>) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ReplaceCommand { next, reply })
            .await
            .map_err(|_| anyhow!("reload supervisor is not running"))?;
        rx.await
            .map_err(|_| anyhow!("reload supervisor stopped before completing replacement"))?
    }

    pub(crate) fn replace_blocking(&self, next: Arc<dyn Generation>) -> Result<()> {
        let run = || {
            let (reply, rx) = oneshot::channel();
            self.tx
                .blocking_send(ReplaceCommand { next, reply })
                .map_err(|_| anyhow!("reload supervisor is not running"))?;
            rx.blocking_recv()
                .map_err(|_| anyhow!("reload supervisor stopped before completing replacement"))?
        };
        match tokio::runtime::Handle::try_current() {
            Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(run)
            }
            _ => run(),
        }
    }
}

pub(crate) struct Supervisor {
    rx: mpsc::Receiver<ReplaceCommand>,
}

impl fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Supervisor").finish_non_exhaustive()
    }
}

pub(crate) fn channel() -> (Handle, Supervisor) {
    let (tx, rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
    (Handle { tx }, Supervisor { rx })
}

impl Supervisor {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn run(self, initial: Arc<dyn Generation>) -> Result<()> {
        self.run_until(initial, pending()).await
    }

    pub(crate) async fn run_until(
        mut self,
        initial: Arc<dyn Generation>,
        shutdown: impl std::future::Future<Output = Result<()>>,
    ) -> Result<()> {
        let mut tasks = GenerationTasks::new();
        if let Err(err) = initial.start_classified(&mut tasks).await {
            initial.prepare_shutdown();
            tasks.shutdown().await;
            initial.retire();
            return Err(err);
        }
        initial.publish();

        let mut active = initial;
        let mut rx_closed = false;
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                biased;

                res = &mut shutdown => {
                    active.prepare_shutdown();
                    tasks.shutdown().await;
                    active.retire();
                    return res;
                }

                Some((is_critical, name, res)) = tasks.join_next_event(), if !tasks.is_empty() => {
                    if is_critical {
                        let err = unexpected_task_exit(name, res);
                        tracing::error!(task = name, %err, "critical generation task exited");
                        active.prepare_shutdown();
                        tasks.shutdown().await;
                        active.retire();
                        return Err(err);
                    }
                    match res {
                        Ok(Ok(())) => {
                            tracing::warn!(task = name, "auxiliary generation task exited early; keeping active listeners running");
                        }
                        Ok(Err(err)) => {
                            tracing::error!(task = name, %err, "auxiliary generation task failed; keeping active listeners running");
                        }
                        Err(join_err) => {
                            tracing::error!(task = name, error = %join_err, "auxiliary generation task panicked; keeping active listeners running");
                        }
                    }
                }

                cmd = self.rx.recv(), if !rx_closed => {
                    let Some(cmd) = cmd else {
                        rx_closed = true;
                        continue;
                    };

                    if cmd.reply.is_closed() {
                        continue;
                    }

                    tasks.shutdown().await;
                    tokio::task::yield_now().await;

                    let mut next_tasks = GenerationTasks::new();
                    match start_with_rebind_retry(&cmd.next, &mut next_tasks).await {
                        Ok(()) => {
                            cmd.next.publish();
                            active = cmd.next;
                            tasks = next_tasks;
                            let _ = cmd.reply.send(Ok(()));
                        }
                        Err(start_err) => {
                            cmd.next.prepare_shutdown();
                            next_tasks.shutdown().await;
                            cmd.next.retire();
                            tokio::task::yield_now().await;

                            let mut rollback_tasks = GenerationTasks::new();
                            match start_with_rebind_retry(&active, &mut rollback_tasks).await {
                                Ok(()) => {
                                    active.publish();
                                    tasks = rollback_tasks;
                                    let _ = cmd.reply.send(Err(start_err));
                                }
                                Err(rollback_err) => {
                                    active.prepare_shutdown();
                                    rollback_tasks.shutdown().await;
                                    active.retire();
                                    let fatal_msg = format!(
                                        "generation replacement failed ({start_err:#}); rollback to previous generation also failed: {rollback_err:#}"
                                    );
                                    let _ = cmd.reply.send(Err(anyhow!("{fatal_msg}")));
                                    return Err(rollback_err.context(format!(
                                        "rollback failed after generation replacement error: {start_err:#}"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn is_addr_in_use(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::AddrInUse)
    })
}

async fn start_with_rebind_retry(
    generation: &Arc<dyn Generation>,
    tasks: &mut GenerationTasks,
) -> Result<()> {
    let mut attempt = 0u32;
    loop {
        match generation.start_classified(tasks).await {
            Ok(()) => return Ok(()),
            Err(err) if is_addr_in_use(&err) && attempt < 10 => {
                tasks.shutdown().await;
                let delay_ms = (5 + u64::from(attempt) * 2).min(25);
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn unexpected_task_exit(
    name: &'static str,
    res: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> anyhow::Error {
    match res {
        Ok(Err(err)) => {
            let detail = format!("critical task '{name}' exited with error: {err}");
            err.context(detail)
        }
        Ok(Ok(())) => anyhow!("active generation task exited unexpectedly ({name})"),
        Err(join_err) => Err::<(), _>(join_err)
            .context(format!("active generation task failed ({name})"))
            .unwrap_err(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{Barrier, Mutex, Notify};

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct MockGeneration {
        id: &'static str,
        start_calls: AtomicUsize,
        publish_calls: AtomicUsize,
        published_log: Arc<Mutex<Vec<&'static str>>>,
        fail_on_call: Option<usize>,
        spawn_task: bool,
        task_dropped: Arc<AtomicBool>,
        in_flight: Option<Arc<AtomicUsize>>,
        max_concurrent: Option<Arc<AtomicUsize>>,
        start_gate: Option<(Arc<Barrier>, Arc<Notify>)>,
    }

    impl MockGeneration {
        fn new(id: &'static str, published_log: Arc<Mutex<Vec<&'static str>>>) -> Arc<Self> {
            Arc::new(Self {
                id,
                start_calls: AtomicUsize::new(0),
                publish_calls: AtomicUsize::new(0),
                published_log,
                fail_on_call: None,
                spawn_task: true,
                task_dropped: Arc::new(AtomicBool::new(false)),
                in_flight: None,
                max_concurrent: None,
                start_gate: None,
            })
        }

        fn failing(id: &'static str, published_log: Arc<Mutex<Vec<&'static str>>>) -> Arc<Self> {
            Arc::new(Self {
                id,
                start_calls: AtomicUsize::new(0),
                publish_calls: AtomicUsize::new(0),
                published_log,
                fail_on_call: Some(1),
                spawn_task: true,
                task_dropped: Arc::new(AtomicBool::new(false)),
                in_flight: None,
                max_concurrent: None,
                start_gate: None,
            })
        }
    }

    #[async_trait::async_trait]
    impl Generation for MockGeneration {
        async fn start(&self, tasks: &mut JoinSet<Result<()>>) -> Result<()> {
            if let (Some(in_flight), Some(max_concurrent)) = (&self.in_flight, &self.max_concurrent)
            {
                let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_concurrent.fetch_max(current, Ordering::SeqCst);
            }

            let call_num = self.start_calls.fetch_add(1, Ordering::SeqCst) + 1;

            if let Some((entered, release)) = &self.start_gate {
                entered.wait().await;
                release.notified().await;
            }

            if self.spawn_task {
                let flag = self.task_dropped.clone();
                flag.store(false, Ordering::SeqCst);
                let guard = DropFlag(flag);
                tasks.spawn(async move {
                    let _guard = guard;
                    pending::<Result<()>>().await
                });
            }

            if let Some(in_flight) = &self.in_flight {
                tokio::task::yield_now().await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
            }

            if self.fail_on_call == Some(call_num) {
                return Err(anyhow!("{} failed on start call {}", self.id, call_num));
            }

            Ok(())
        }

        fn publish(&self) {
            self.publish_calls.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut log) = self.published_log.try_lock() {
                log.push(self.id);
            }
        }
    }

    struct TcpGeneration {
        addr: SocketAddr,
        response: &'static [u8],
        publish_calls: AtomicUsize,
        fail_after_bind: bool,
    }

    impl TcpGeneration {
        fn new(addr: SocketAddr, response: &'static [u8]) -> Arc<Self> {
            Arc::new(Self {
                addr,
                response,
                publish_calls: AtomicUsize::new(0),
                fail_after_bind: false,
            })
        }

        fn failing_after_bind(addr: SocketAddr) -> Arc<Self> {
            Arc::new(Self {
                addr,
                response: b"never",
                publish_calls: AtomicUsize::new(0),
                fail_after_bind: true,
            })
        }
    }

    #[async_trait::async_trait]
    impl Generation for TcpGeneration {
        async fn start(&self, tasks: &mut JoinSet<Result<()>>) -> Result<()> {
            let listener = TcpListener::bind(self.addr)
                .await
                .with_context(|| format!("failed to bind {}", self.addr))?;
            let response = self.response;
            tasks.spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await?;
                    stream.write_all(response).await?;
                    stream.shutdown().await?;
                }
            });

            if self.fail_after_bind {
                return Err(anyhow!(
                    "simulated partial failure after binding {}",
                    self.addr
                ));
            }

            Ok(())
        }

        fn publish(&self) {
            self.publish_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn read_tcp_response(addr: SocketAddr) -> Vec<u8> {
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to active generation");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read response");
        buf
    }

    async fn reserve_ephemeral_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        listener.local_addr().expect("local addr")
    }

    #[tokio::test]
    async fn initial_start_and_replace_success() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let gen1 = MockGeneration::new("gen1", log.clone());
        let gen2 = MockGeneration::new("gen2", log.clone());

        let (handle, supervisor) = channel();
        let sup_task = tokio::spawn(supervisor.run(gen1.clone()));

        handle
            .replace(gen2.clone())
            .await
            .expect("replace with gen2");
        assert!(gen1.task_dropped.load(Ordering::SeqCst));
        assert!(!gen2.task_dropped.load(Ordering::SeqCst));
        assert_eq!(gen1.publish_calls.load(Ordering::SeqCst), 1);
        assert_eq!(gen2.publish_calls.load(Ordering::SeqCst), 1);

        // Restart with the same generation instance
        handle.replace(gen2.clone()).await.expect("restart gen2");
        assert_eq!(gen2.start_calls.load(Ordering::SeqCst), 2);
        assert_eq!(gen2.publish_calls.load(Ordering::SeqCst), 2);

        sup_task.abort();
        let _ = sup_task.await;
        assert_eq!(*log.lock().await, vec!["gen1", "gen2", "gen2"]);
    }

    #[tokio::test]
    async fn initial_start_failure_cleans_up_partial_tasks_without_publish() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let gen1 = MockGeneration::failing("gen1", log.clone());

        let (_handle, supervisor) = channel();
        let err = supervisor
            .run(gen1.clone())
            .await
            .expect_err("initial start should fail");
        assert!(err.to_string().contains("gen1 failed"));
        assert!(gen1.task_dropped.load(Ordering::SeqCst));
        assert_eq!(gen1.publish_calls.load(Ordering::SeqCst), 0);
        assert!(log.lock().await.is_empty());
    }

    #[tokio::test]
    async fn replace_failure_rolls_back_and_supervisor_continues() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let gen1 = MockGeneration::new("gen1", log.clone());
        let bad = MockGeneration::failing("bad", log.clone());
        let gen3 = MockGeneration::new("gen3", log.clone());

        let (handle, supervisor) = channel();
        let sup_task = tokio::spawn(supervisor.run(gen1.clone()));

        let err = handle
            .replace(bad.clone())
            .await
            .expect_err("bad generation should fail");
        assert!(err.to_string().contains("bad failed"));
        assert!(bad.task_dropped.load(Ordering::SeqCst));
        assert_eq!(bad.publish_calls.load(Ordering::SeqCst), 0);
        assert_eq!(gen1.start_calls.load(Ordering::SeqCst), 2);
        assert_eq!(gen1.publish_calls.load(Ordering::SeqCst), 2);
        assert!(!gen1.task_dropped.load(Ordering::SeqCst));

        // Supervisor should still accept a subsequent valid replacement
        handle
            .replace(gen3.clone())
            .await
            .expect("replace with gen3 after rollback");
        assert!(gen1.task_dropped.load(Ordering::SeqCst));
        assert_eq!(gen3.publish_calls.load(Ordering::SeqCst), 1);

        sup_task.abort();
        let _ = sup_task.await;
        assert_eq!(*log.lock().await, vec!["gen1", "gen1", "gen3"]);
    }

    #[tokio::test]
    async fn replace_failure_and_rollback_failure_is_fatal() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let gen1 = Arc::new(MockGeneration {
            id: "gen1",
            start_calls: AtomicUsize::new(0),
            publish_calls: AtomicUsize::new(0),
            published_log: log.clone(),
            fail_on_call: Some(2),
            spawn_task: true,
            task_dropped: Arc::new(AtomicBool::new(false)),
            in_flight: None,
            max_concurrent: None,
            start_gate: None,
        });
        let bad = MockGeneration::failing("bad", log.clone());

        let (handle, supervisor) = channel();
        let sup_task = tokio::spawn(supervisor.run(gen1.clone()));

        let replace_err = handle
            .replace(bad.clone())
            .await
            .expect_err("double failure should error");
        assert!(replace_err.to_string().contains("rollback"));

        let sup_err = sup_task
            .await
            .expect("supervisor task join")
            .expect_err("supervisor should exit with fatal error");
        assert!(sup_err.to_string().contains("rollback failed"));
        assert!(bad.task_dropped.load(Ordering::SeqCst));
        assert!(gen1.task_dropped.load(Ordering::SeqCst));

        // Subsequent calls fail cleanly because supervisor stopped
        let after_err = handle
            .replace(MockGeneration::new("after", log))
            .await
            .unwrap_err();
        assert!(after_err.to_string().contains("not running"));
    }

    #[tokio::test]
    async fn active_task_error_propagates_and_shuts_down_siblings() {
        struct CrashingGen {
            sibling_dropped: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl Generation for CrashingGen {
            async fn start(&self, tasks: &mut JoinSet<Result<()>>) -> Result<()> {
                let guard = DropFlag(self.sibling_dropped.clone());
                tasks.spawn(async move {
                    let _guard = guard;
                    pending::<Result<()>>().await
                });
                tasks.spawn(async move {
                    tokio::task::yield_now().await;
                    Err(anyhow!("inbound listener crashed"))
                });
                Ok(())
            }
            fn publish(&self) {}
        }

        let sibling_dropped = Arc::new(AtomicBool::new(false));
        let crashing_gen = Arc::new(CrashingGen {
            sibling_dropped: sibling_dropped.clone(),
        });

        let (_handle, supervisor) = channel();
        let err = supervisor
            .run(crashing_gen)
            .await
            .expect_err("task error should propagate");
        assert!(err.to_string().contains("inbound listener crashed"));
        assert!(sibling_dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn active_task_unexpected_ok_exit_propagates_error() {
        struct EarlyExitGen;

        #[async_trait::async_trait]
        impl Generation for EarlyExitGen {
            async fn start(&self, tasks: &mut JoinSet<Result<()>>) -> Result<()> {
                tasks.spawn(async move { Ok(()) });
                Ok(())
            }
            fn publish(&self) {}
        }

        let (_handle, supervisor) = channel();
        let err = supervisor
            .run(Arc::new(EarlyExitGen))
            .await
            .expect_err("unexpected Ok exit should error");
        assert!(err.to_string().contains("exited unexpectedly"));
    }

    #[tokio::test]
    async fn active_task_panic_propagates_error() {
        struct PanickingGen;

        #[async_trait::async_trait]
        impl Generation for PanickingGen {
            async fn start(&self, tasks: &mut JoinSet<Result<()>>) -> Result<()> {
                tasks.spawn(async move {
                    panic!("dns task exploded");
                });
                Ok(())
            }
            fn publish(&self) {}
        }

        let (_handle, supervisor) = channel();
        let err = supervisor
            .run(Arc::new(PanickingGen))
            .await
            .expect_err("panic should propagate as error");
        assert!(err.to_string().contains("active generation task failed"));
    }

    #[tokio::test]
    async fn real_tcp_port_release_across_replace_rollback_and_cancel() {
        let addr = reserve_ephemeral_addr().await;
        let gen1 = TcpGeneration::new(addr, b"gen1");
        let gen2 = TcpGeneration::new(addr, b"gen2");
        let failing = TcpGeneration::failing_after_bind(addr);

        let (handle, supervisor) = channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let sup_task = tokio::spawn(async move {
            tokio::select! {
                res = supervisor.run(gen1) => res,
                _ = stop_rx => Ok(()),
            }
        });

        // Wait until gen1 is bound and serving
        let mut resp = Vec::new();
        for _ in 0..20 {
            if let Ok(mut stream) = TcpStream::connect(addr).await {
                stream.read_to_end(&mut resp).await.unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(resp, b"gen1");

        // Replace with gen2 on the exact same port
        handle
            .replace(gen2.clone())
            .await
            .expect("gen2 should rebind port");
        assert_eq!(read_tcp_response(addr).await, b"gen2");

        // Failed replacement that binds the port before failing must release it for rollback
        let err = handle
            .replace(failing.clone())
            .await
            .expect_err("failing gen must error");
        assert!(err.to_string().contains("simulated partial failure"));
        assert_eq!(failing.publish_calls.load(Ordering::SeqCst), 0);
        assert_eq!(read_tcp_response(addr).await, b"gen2");

        // Restart with the same gen2 instance on the exact same port
        handle
            .replace(gen2.clone())
            .await
            .expect("restart gen2 on same port");
        assert_eq!(read_tcp_response(addr).await, b"gen2");

        // Outer select cancels run -> port is released once aborted task is dropped
        let _ = stop_tx.send(());
        sup_task.await.expect("join").expect("clean outer cancel");

        let mut rebound = None;
        for _ in 0..20 {
            if let Ok(listener) = TcpListener::bind(addr).await {
                rebound = Some(listener);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            rebound.is_some(),
            "port must be released after outer cancel"
        );

        assert!(handle.replace(gen2).await.is_err());
    }

    #[tokio::test]
    async fn cancelling_supervisor_mid_replace_unblocks_caller_with_error() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let gen1 = MockGeneration::new("gen1", log.clone());

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Notify::new());
        let slow_gen = Arc::new(MockGeneration {
            id: "slow",
            start_calls: AtomicUsize::new(0),
            publish_calls: AtomicUsize::new(0),
            published_log: log,
            fail_on_call: None,
            spawn_task: true,
            task_dropped: Arc::new(AtomicBool::new(false)),
            in_flight: None,
            max_concurrent: None,
            start_gate: Some((entered.clone(), release)),
        });

        let (handle, supervisor) = channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let sup_task = tokio::spawn(async move {
            tokio::select! {
                res = supervisor.run(gen1) => res,
                _ = stop_rx => Ok(()),
            }
        });

        let h = handle.clone();
        let replace_task = tokio::spawn(async move { h.replace(slow_gen).await });
        entered.wait().await;

        let _ = stop_tx.send(());
        sup_task.await.expect("join").expect("outer cancel ok");

        let err = tokio::time::timeout(Duration::from_secs(1), replace_task)
            .await
            .expect("replace must not hang")
            .expect("replace task join")
            .expect_err("replace must fail when supervisor is cancelled");
        assert!(err.to_string().contains("stopped"));
    }

    #[tokio::test]
    async fn client_cancellation_in_flight_and_queued() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let gen1 = MockGeneration::new("gen1", log.clone());

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Notify::new());
        let gen2 = Arc::new(MockGeneration {
            id: "gen2",
            start_calls: AtomicUsize::new(0),
            publish_calls: AtomicUsize::new(0),
            published_log: log.clone(),
            fail_on_call: None,
            spawn_task: true,
            task_dropped: Arc::new(AtomicBool::new(false)),
            in_flight: None,
            max_concurrent: None,
            start_gate: Some((entered.clone(), release.clone())),
        });
        let cancelled_queued = MockGeneration::new("cancelled_queued", log.clone());
        let gen3 = MockGeneration::new("gen3", log.clone());

        let (handle, supervisor) = channel();
        let sup_task = tokio::spawn(supervisor.run(gen1));

        // Start gen2 replacement and wait until it is actively inside gen2.start()
        let h2 = handle.clone();
        let gen2_call = tokio::spawn(async move { h2.replace(gen2).await });
        entered.wait().await;

        // Queue another replacement while gen2 is in-flight, then cancel both callers
        let h_queued = handle.clone();
        let queued_gen = cancelled_queued.clone();
        let queued_call = tokio::spawn(async move { h_queued.replace(queued_gen).await });
        tokio::task::yield_now().await;

        gen2_call.abort();
        queued_call.abort();
        let _ = gen2_call.await;
        let _ = queued_call.await;

        // Release gen2: supervisor must finish gen2 cleanly and skip the already-cancelled queued command
        release.notify_one();

        handle
            .replace(gen3.clone())
            .await
            .expect("gen3 succeeds after cancelled callers");
        assert_eq!(cancelled_queued.start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(gen3.publish_calls.load(Ordering::SeqCst), 1);

        sup_task.abort();
        let _ = sup_task.await;
        assert_eq!(*log.lock().await, vec!["gen1", "gen2", "gen3"]);
    }

    #[tokio::test]
    async fn concurrent_and_duplicate_replace_calls_are_serialized() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));

        let make_gen = |id: &'static str| {
            Arc::new(MockGeneration {
                id,
                start_calls: AtomicUsize::new(0),
                publish_calls: AtomicUsize::new(0),
                published_log: log.clone(),
                fail_on_call: None,
                spawn_task: true,
                task_dropped: Arc::new(AtomicBool::new(false)),
                in_flight: Some(in_flight.clone()),
                max_concurrent: Some(max_concurrent.clone()),
                start_gate: None,
            })
        };

        let gen1 = make_gen("gen1");
        let gen2 = make_gen("gen2");
        let gen3 = make_gen("gen3");

        let (handle, supervisor) = channel();
        let sup_task = tokio::spawn(supervisor.run(gen1));

        let mut callers = JoinSet::new();
        for g in [gen2.clone(), gen2.clone(), gen3.clone(), gen2.clone()] {
            let h = handle.clone();
            callers.spawn(async move { h.replace(g).await });
        }

        while let Some(res) = callers.join_next().await {
            res.expect("caller join").expect("replace ok");
        }

        assert_eq!(max_concurrent.load(Ordering::SeqCst), 1);
        assert_eq!(gen2.start_calls.load(Ordering::SeqCst), 3);
        assert_eq!(gen3.start_calls.load(Ordering::SeqCst), 1);

        sup_task.abort();
        let _ = sup_task.await;
    }

    #[tokio::test]
    async fn dropping_all_handles_keeps_supervisor_alive_even_with_zero_tasks() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let empty_gen = Arc::new(MockGeneration {
            id: "empty",
            start_calls: AtomicUsize::new(0),
            publish_calls: AtomicUsize::new(0),
            published_log: log,
            fail_on_call: None,
            spawn_task: false,
            task_dropped: Arc::new(AtomicBool::new(false)),
            in_flight: None,
            max_concurrent: None,
            start_gate: None,
        });

        let (handle, supervisor) = channel();
        let mut sup_task = tokio::spawn(supervisor.run(empty_gen));
        drop(handle);

        let timed_out = tokio::time::timeout(Duration::from_millis(50), &mut sup_task).await;
        assert!(
            timed_out.is_err(),
            "supervisor must stay alive until externally cancelled"
        );

        sup_task.abort();
        let _ = sup_task.await;
    }

    #[tokio::test]
    async fn replace_after_supervisor_dropped_returns_error() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (handle, supervisor) = channel();
        drop(supervisor);

        let err = handle
            .replace(MockGeneration::new("gen1", log))
            .await
            .expect_err("replace must fail when supervisor is dropped");
        assert!(err.to_string().contains("not running"));
    }

    #[tokio::test]
    async fn auxiliary_task_failure_does_not_tear_down_critical_service() {
        struct MixedGen {
            critical_alive: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl Generation for MixedGen {
            async fn start_classified(&self, tasks: &mut GenerationTasks) -> Result<()> {
                let alive = self.critical_alive.clone();
                alive.store(true, Ordering::SeqCst);
                struct ClearOnDrop(Arc<AtomicBool>);
                impl Drop for ClearOnDrop {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::SeqCst);
                    }
                }
                tasks.spawn_critical("inbound-listener", async move {
                    let _guard = ClearOnDrop(alive);
                    pending::<Result<()>>().await
                });
                tasks.spawn_auxiliary("stats-loop", async move {
                    tokio::task::yield_now().await;
                    Err(anyhow!("simulated auxiliary stats failure"))
                });
                Ok(())
            }
            fn publish(&self) {}
        }

        let critical_alive = Arc::new(AtomicBool::new(false));
        let gen1 = Arc::new(MixedGen {
            critical_alive: critical_alive.clone(),
        });
        let (_handle, supervisor) = channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let sup_task = tokio::spawn(supervisor.run_until(gen1, async move {
            let _ = stop_rx.await;
            Ok(())
        }));

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            critical_alive.load(Ordering::SeqCst),
            "critical task must remain alive after auxiliary task error"
        );

        let _ = stop_tx.send(());
        sup_task.await.unwrap().unwrap();
        assert!(!critical_alive.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn shutdown_drops_tasks_before_retire_runs() {
        struct OrderGen {
            events: Arc<parking_lot::Mutex<Vec<&'static str>>>,
        }

        struct RouteGuardDrop(Arc<parking_lot::Mutex<Vec<&'static str>>>);
        impl Drop for RouteGuardDrop {
            fn drop(&mut self) {
                self.0.lock().push("routes-dropped");
            }
        }

        #[async_trait::async_trait]
        impl Generation for OrderGen {
            async fn start_classified(&self, tasks: &mut GenerationTasks) -> Result<()> {
                let events = self.events.clone();
                tasks.spawn_critical("tun", async move {
                    let _routes = RouteGuardDrop(events);
                    pending::<Result<()>>().await
                });
                Ok(())
            }
            fn publish(&self) {}
            fn prepare_shutdown(&self) {
                self.events.lock().push("prepare-shutdown");
            }
            fn retire(&self) {
                self.events.lock().push("retire-flush-db");
            }
        }

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let gen1 = Arc::new(OrderGen {
            events: events.clone(),
        });
        let (_handle, supervisor) = channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let sup_task = tokio::spawn(supervisor.run_until(gen1, async move {
            let _ = stop_rx.await;
            Ok(())
        }));

        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = stop_tx.send(());
        sup_task.await.unwrap().unwrap();
        assert_eq!(
            *events.lock(),
            vec!["prepare-shutdown", "routes-dropped", "retire-flush-db"]
        );
    }
}
